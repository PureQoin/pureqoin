//! Minimal deterministic inference runtime for Llama-architecture open-weight
//! models stored as safetensors (bf16 or f32), e.g. SmolLM2-135M-Instruct.
//!
//! Determinism: every dot product is computed in a fixed order with eight f32
//! accumulators combined in a fixed order; Rust never reassociates or fuses
//! float operations, so the same inputs give bit-identical logits on any
//! IEEE-754 machine running this code. Threads only split *which* rows are
//! computed, never the order inside a dot product.
//!
//! The model bundle ID pins weights, tokenizer and these decoding rules:
//! H(["model", sha512(weights), sha512(tokenizer), RUNTIME_ID]).

use serde_json::Value as J;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::path::Path;

pub const RUNTIME_ID: &str = "pqn-llama-f32-greedy-v1";
/// T8.1 tolerance: a claimed token's logit may trail the maximum by at most this.
pub const TOLERANCE: f32 = 0.01;

pub struct Config {
    pub hidden: usize,
    pub heads: usize,
    pub kv_heads: usize,
    pub layers: usize,
    pub inter: usize,
    pub vocab: usize,
    pub rope_theta: f32,
    pub eps: f32,
    pub eos: u32,
}

struct Layer {
    ln1: Vec<f32>,
    wq: Vec<f32>,
    wk: Vec<f32>,
    wv: Vec<f32>,
    wo: Vec<f32>,
    ln2: Vec<f32>,
    wg: Vec<f32>,
    wu: Vec<f32>,
    wd: Vec<f32>,
}

pub struct Model {
    pub cfg: Config,
    embed: Vec<f32>,
    layers: Vec<Layer>,
    norm: Vec<f32>,
    lm_head: Option<Vec<f32>>,
    pub id: String,
    threads: usize,
}

fn sha512_file(p: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Model bundle identifier (256 hex): binds weights, tokenizer and runtime rules.
pub fn bundle_id(dir: &Path) -> Result<String, String> {
    use tvk::codec::Value;
    let w = sha512_file(&dir.join("model.safetensors"))?;
    let t = sha512_file(&dir.join("tokenizer.json"))?;
    Ok(tvk::codec::h(&Value::l(vec![Value::s("model"), Value::s(&w), Value::s(&t), Value::s(RUNTIME_ID)])))
}

struct SafeTensors {
    data: Vec<u8>,
    header: HashMap<String, (String, Vec<usize>, usize, usize)>,
    base: usize,
}

impl SafeTensors {
    fn open(p: &Path) -> Result<SafeTensors, String> {
        let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if data.len() < 8 {
            return Err("safetensors too short".into());
        }
        let n = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
        if n > 100 << 20 || 8 + n > data.len() {
            return Err("bad safetensors header length".into());
        }
        let hj: J = serde_json::from_slice(&data[8..8 + n]).map_err(|e| e.to_string())?;
        let mut header = HashMap::new();
        for (k, v) in hj.as_object().ok_or("header not an object")? {
            if k == "__metadata__" {
                continue;
            }
            let dtype = v["dtype"].as_str().ok_or("dtype")?.to_string();
            let shape: Vec<usize> = v["shape"].as_array().ok_or("shape")?.iter().map(|x| x.as_u64().unwrap() as usize).collect();
            let off = v["data_offsets"].as_array().ok_or("offsets")?;
            header.insert(k.clone(), (dtype, shape, off[0].as_u64().unwrap() as usize, off[1].as_u64().unwrap() as usize));
        }
        Ok(SafeTensors { data, header, base: 8 + n })
    }
    fn get(&self, name: &str, want: &[usize]) -> Result<Vec<f32>, String> {
        let (dt, shape, a, b) = self.header.get(name).ok_or_else(|| format!("tensor {name} missing"))?;
        if shape != want {
            return Err(format!("tensor {name}: shape {shape:?}, expected {want:?}"));
        }
        let raw = self.data.get(self.base + a..self.base + b).ok_or("tensor out of bounds")?;
        let n: usize = want.iter().product();
        match dt.as_str() {
            "BF16" if raw.len() == 2 * n => Ok(raw.chunks_exact(2).map(|c| f32::from_bits((u16::from_le_bytes([c[0], c[1]]) as u32) << 16)).collect()),
            "F32" if raw.len() == 4 * n => Ok(raw.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()),
            _ => Err(format!("tensor {name}: unsupported dtype {dt}")),
        }
    }
    fn has(&self, name: &str) -> bool {
        self.header.contains_key(name)
    }
}

/// Fixed-order dot product (8 lanes, combined in a fixed tree).
#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; 8];
    let n8 = a.len() / 8 * 8;
    let mut i = 0;
    while i < n8 {
        for l in 0..8 {
            acc[l] += a[i + l] * b[i + l];
        }
        i += 8;
    }
    let mut tail = 0f32;
    for j in n8..a.len() {
        tail += a[j] * b[j];
    }
    ((acc[0] + acc[1]) + (acc[2] + acc[3])) + ((acc[4] + acc[5]) + (acc[6] + acc[7])) + tail
}

/// out[t][o] = x[t] . w[o]  (w is [out, inn] row-major). Parallel over rows.
fn matmul(x: &[f32], t: usize, inn: usize, w: &[f32], out_dim: usize, threads: usize) -> Vec<f32> {
    let mut out = vec![0f32; t * out_dim];
    let chunk = out_dim.div_ceil(threads.max(1));
    let parts: Vec<(usize, Vec<f32>)> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..out_dim)
            .step_by(chunk)
            .map(|o0| {
                let o1 = (o0 + chunk).min(out_dim);
                sc.spawn(move || {
                    let mut r = vec![0f32; t * (o1 - o0)];
                    for o in o0..o1 {
                        let wr = &w[o * inn..(o + 1) * inn];
                        for ti in 0..t {
                            r[ti * (o1 - o0) + (o - o0)] = dot(&x[ti * inn..(ti + 1) * inn], wr);
                        }
                    }
                    (o0, r)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (o0, r) in parts {
        let w_ = r.len() / t;
        for ti in 0..t {
            out[ti * out_dim + o0..ti * out_dim + o0 + w_].copy_from_slice(&r[ti * w_..(ti + 1) * w_]);
        }
    }
    out
}

fn rmsnorm(x: &[f32], w: &[f32], eps: f32) -> Vec<f32> {
    let d = w.len();
    let mut out = vec![0f32; x.len()];
    for (row, o) in x.chunks(d).zip(out.chunks_mut(d)) {
        let ss = dot(row, row) / d as f32;
        let s = 1.0 / (ss + eps).sqrt();
        for i in 0..d {
            o[i] = row[i] * s * w[i];
        }
    }
    out
}

/// KV cache for one sequence.
pub struct Cache {
    k: Vec<Vec<f32>>,
    v: Vec<Vec<f32>>,
    pub len: usize,
}

impl Model {
    pub fn load(dir: &Path, threads: usize) -> Result<Model, String> {
        let cj: J = serde_json::from_slice(&std::fs::read(dir.join("config.json")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let g = |k: &str| cj[k].as_u64().ok_or_else(|| format!("config.{k} missing")).map(|x| x as usize);
        if cj["model_type"].as_str() != Some("llama") {
            return Err("only Llama-architecture models are supported".into());
        }
        let cfg = Config {
            hidden: g("hidden_size")?,
            heads: g("num_attention_heads")?,
            kv_heads: g("num_key_value_heads")?,
            layers: g("num_hidden_layers")?,
            inter: g("intermediate_size")?,
            vocab: g("vocab_size")?,
            rope_theta: cj["rope_theta"].as_f64().unwrap_or(10000.0) as f32,
            eps: cj["rms_norm_eps"].as_f64().unwrap_or(1e-5) as f32,
            eos: cj["eos_token_id"].as_u64().unwrap_or(2) as u32,
        };
        let st = SafeTensors::open(&dir.join("model.safetensors"))?;
        let (d, hd) = (cfg.hidden, cfg.hidden / cfg.heads);
        let kvd = cfg.kv_heads * hd;
        let mut layers = Vec::with_capacity(cfg.layers);
        for i in 0..cfg.layers {
            let p = format!("model.layers.{i}.");
            layers.push(Layer {
                ln1: st.get(&format!("{p}input_layernorm.weight"), &[d])?,
                wq: st.get(&format!("{p}self_attn.q_proj.weight"), &[d, d])?,
                wk: st.get(&format!("{p}self_attn.k_proj.weight"), &[kvd, d])?,
                wv: st.get(&format!("{p}self_attn.v_proj.weight"), &[kvd, d])?,
                wo: st.get(&format!("{p}self_attn.o_proj.weight"), &[d, d])?,
                ln2: st.get(&format!("{p}post_attention_layernorm.weight"), &[d])?,
                wg: st.get(&format!("{p}mlp.gate_proj.weight"), &[cfg.inter, d])?,
                wu: st.get(&format!("{p}mlp.up_proj.weight"), &[cfg.inter, d])?,
                wd: st.get(&format!("{p}mlp.down_proj.weight"), &[d, cfg.inter])?,
            });
        }
        let embed = st.get("model.embed_tokens.weight", &[cfg.vocab, d])?;
        let norm = st.get("model.norm.weight", &[d])?;
        let lm_head = if st.has("lm_head.weight") { Some(st.get("lm_head.weight", &[cfg.vocab, d])?) } else { None };
        let id = bundle_id(dir)?;
        Ok(Model { cfg, embed, layers, norm, lm_head, id, threads })
    }

    pub fn new_cache(&self) -> Cache {
        Cache { k: vec![Vec::new(); self.cfg.layers], v: vec![Vec::new(); self.cfg.layers], len: 0 }
    }

    /// Run `tokens` (appended after the cache) and return logits for each of
    /// them ([t][vocab]), or only the last row if `last_only`.
    pub fn forward(&self, tokens: &[u32], cache: &mut Cache, last_only: bool) -> Vec<Vec<f32>> {
        let c = &self.cfg;
        let (d, hd) = (c.hidden, c.hidden / c.heads);
        let kvd = c.kv_heads * hd;
        let group = c.heads / c.kv_heads;
        let t = tokens.len();
        let p0 = cache.len;
        let mut x = vec![0f32; t * d];
        for (i, &tok) in tokens.iter().enumerate() {
            let tok = (tok as usize).min(c.vocab - 1);
            x[i * d..(i + 1) * d].copy_from_slice(&self.embed[tok * d..(tok + 1) * d]);
        }
        // RoPE tables (rotate-half convention).
        let half = hd / 2;
        let inv: Vec<f32> = (0..half).map(|i| 1.0 / c.rope_theta.powf(2.0 * i as f32 / hd as f32)).collect();
        let rope = |v: &mut [f32], pos: usize| {
            for h in 0..v.len() / hd {
                let s = &mut v[h * hd..(h + 1) * hd];
                for i in 0..half {
                    let a = pos as f32 * inv[i];
                    let (sn, cs) = a.sin_cos();
                    let (x1, x2) = (s[i], s[i + half]);
                    s[i] = x1 * cs - x2 * sn;
                    s[i + half] = x2 * cs + x1 * sn;
                }
            }
        };
        let scale = 1.0 / (hd as f32).sqrt();
        for (li, l) in self.layers.iter().enumerate() {
            let xn = rmsnorm(&x, &l.ln1, c.eps);
            let mut q = matmul(&xn, t, d, &l.wq, d, self.threads);
            let mut k = matmul(&xn, t, d, &l.wk, kvd, self.threads);
            let v = matmul(&xn, t, d, &l.wv, kvd, self.threads);
            for i in 0..t {
                rope(&mut q[i * d..(i + 1) * d], p0 + i);
                rope(&mut k[i * kvd..(i + 1) * kvd], p0 + i);
            }
            cache.k[li].extend_from_slice(&k);
            cache.v[li].extend_from_slice(&v);
            let (kc, vc) = (&cache.k[li], &cache.v[li]);
            let mut att = vec![0f32; t * d];
            for i in 0..t {
                let pos = p0 + i;
                for h in 0..c.heads {
                    let kh = h / group;
                    let qh = &q[i * d + h * hd..i * d + (h + 1) * hd];
                    let mut sc: Vec<f32> = (0..=pos).map(|j| dot(qh, &kc[j * kvd + kh * hd..j * kvd + (kh + 1) * hd]) * scale).collect();
                    let m = sc.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                    let mut sum = 0f32;
                    for s in sc.iter_mut() {
                        *s = (*s - m).exp();
                        sum += *s;
                    }
                    let o = &mut att[i * d + h * hd..i * d + (h + 1) * hd];
                    for (j, s) in sc.iter().enumerate() {
                        let w = s / sum;
                        let vj = &vc[j * kvd + kh * hd..j * kvd + (kh + 1) * hd];
                        for e in 0..hd {
                            o[e] += w * vj[e];
                        }
                    }
                }
            }
            let o = matmul(&att, t, d, &l.wo, d, self.threads);
            for i in 0..x.len() {
                x[i] += o[i];
            }
            let xn2 = rmsnorm(&x, &l.ln2, c.eps);
            let gt = matmul(&xn2, t, d, &l.wg, c.inter, self.threads);
            let up = matmul(&xn2, t, d, &l.wu, c.inter, self.threads);
            let act: Vec<f32> = gt.iter().zip(up.iter()).map(|(g, u)| g / (1.0 + (-g).exp()) * u).collect();
            let dn = matmul(&act, t, c.inter, &l.wd, d, self.threads);
            for i in 0..x.len() {
                x[i] += dn[i];
            }
        }
        cache.len += t;
        let (rows, xs) = if last_only { (1, x[(t - 1) * d..].to_vec()) } else { (t, x) };
        let xn = rmsnorm(&xs, &self.norm, c.eps);
        let head = self.lm_head.as_ref().unwrap_or(&self.embed);
        let logits = matmul(&xn, rows, d, head, c.vocab, self.threads);
        logits.chunks(c.vocab).map(|r| r.to_vec()).collect()
    }

    /// Greedy decoding (argmax, lowest ID on ties) until EOS or max_tokens.
    pub fn generate(&self, prompt: &[u32], max_tokens: usize) -> Vec<u32> {
        let mut cache = self.new_cache();
        let mut logits = self.forward(prompt, &mut cache, true).pop().unwrap();
        let mut out = Vec::new();
        for _ in 0..max_tokens {
            let next = argmax(&logits);
            out.push(next);
            if next == self.cfg.eos {
                break;
            }
            logits = self.forward(&[next], &mut cache, true).pop().unwrap();
        }
        out
    }

    /// T8.1 verification by one teacher-forced pass over prompt+output.
    /// Returns Ok(max gap observed) or Err(reason) for a failing claim.
    pub fn verify(&self, prompt: &[u32], output: &[u32], max_tokens: usize) -> Result<f32, String> {
        if output.is_empty() || output.len() > max_tokens {
            return Err("output length out of range".into());
        }
        if let Some(p) = output.iter().position(|&x| x == self.cfg.eos) {
            if p + 1 != output.len() {
                return Err("tokens after the end token".into());
            }
        } else if output.len() != max_tokens {
            return Err("stopped early without the end token".into());
        }
        let mut seq = prompt.to_vec();
        seq.extend_from_slice(&output[..output.len() - 1]);
        let mut cache = self.new_cache();
        let all = self.forward(&seq, &mut cache, false);
        let mut worst = 0f32;
        for (i, &tok) in output.iter().enumerate() {
            let row = &all[prompt.len() - 1 + i];
            if tok as usize >= row.len() {
                return Err(format!("token {tok} outside the vocabulary"));
            }
            let m = row.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let gap = m - row[tok as usize];
            if gap > TOLERANCE {
                return Err(format!("position {i}: token {tok} trails the best logit by {gap:.4}"));
            }
            worst = worst.max(gap);
        }
        Ok(worst)
    }
}

pub fn argmax(v: &[f32]) -> u32 {
    let mut best = 0usize;
    for i in 1..v.len() {
        if v[i] > v[best] {
            best = i;
        }
    }
    best as u32
}

// ------------------------------------------------------------ tokenizer ---

/// Byte-level BPE from tokenizer.json (GPT-2 style). Encoding uses a simple
/// pre-tokenizer (words with a leading space, single digits, punctuation
/// runs); it only prepares prompts. Verification works on token IDs.
pub struct Tokenizer {
    vocab: HashMap<String, u32>,
    rev: Vec<String>,
    ranks: HashMap<(String, String), usize>,
    special: HashMap<String, u32>,
    byte_enc: Vec<char>,
    byte_dec: HashMap<char, u8>,
}

fn bytes_to_unicode() -> Vec<char> {
    let mut bs: Vec<u32> = (b'!' as u32..=b'~' as u32).chain(0xA1..=0xAC).chain(0xAE..=0xFF).collect();
    let mut cs = bs.clone();
    let mut n = 0;
    for b in 0..256u32 {
        if !bs.contains(&b) {
            bs.push(b);
            cs.push(256 + n);
            n += 1;
        }
    }
    let mut out = vec![' '; 256];
    for (b, c) in bs.iter().zip(cs.iter()) {
        out[*b as usize] = char::from_u32(*c).unwrap();
    }
    out
}

impl Tokenizer {
    pub fn load(dir: &Path) -> Result<Tokenizer, String> {
        let j: J = serde_json::from_slice(&std::fs::read(dir.join("tokenizer.json")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let mut vocab = HashMap::new();
        for (k, v) in j["model"]["vocab"].as_object().ok_or("vocab")? {
            vocab.insert(k.clone(), v.as_u64().unwrap() as u32);
        }
        let mut rev = vec![String::new(); vocab.len()];
        for (k, v) in &vocab {
            if (*v as usize) < rev.len() {
                rev[*v as usize] = k.clone();
            }
        }
        let mut ranks = HashMap::new();
        for (i, m) in j["model"]["merges"].as_array().ok_or("merges")?.iter().enumerate() {
            let (a, b) = match m {
                J::String(s) => {
                    let (a, b) = s.split_once(' ').ok_or("merge")?;
                    (a.to_string(), b.to_string())
                }
                J::Array(p) => (p[0].as_str().unwrap().to_string(), p[1].as_str().unwrap().to_string()),
                _ => return Err("merge format".into()),
            };
            ranks.insert((a, b), i);
        }
        let mut special = HashMap::new();
        for t in j["added_tokens"].as_array().into_iter().flatten() {
            special.insert(t["content"].as_str().unwrap().to_string(), t["id"].as_u64().unwrap() as u32);
        }
        let byte_enc = bytes_to_unicode();
        let byte_dec = byte_enc.iter().enumerate().map(|(i, c)| (*c, i as u8)).collect();
        Ok(Tokenizer { vocab, rev, ranks, special, byte_enc, byte_dec })
    }

    fn bpe(&self, word: &str) -> Vec<u32> {
        let mut parts: Vec<String> = word.chars().map(|c| c.to_string()).collect();
        loop {
            let mut best: Option<(usize, usize)> = None;
            for i in 0..parts.len().saturating_sub(1) {
                if let Some(&r) = self.ranks.get(&(parts[i].clone(), parts[i + 1].clone())) {
                    if best.is_none_or(|b| r < b.0) {
                        best = Some((r, i));
                    }
                }
            }
            let Some((_, i)) = best else { break };
            let merged = format!("{}{}", parts[i], parts[i + 1]);
            parts.splice(i..i + 2, [merged]);
        }
        parts.iter().filter_map(|p| self.vocab.get(p).copied()).collect()
    }

    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut out = Vec::new();
        // Special tokens first (e.g. <|im_start|>), then byte-level BPE on the rest.
        let mut rest = text;
        while !rest.is_empty() {
            let next_special = self.special.iter().filter_map(|(s, id)| rest.find(s.as_str()).map(|p| (p, s.len(), *id))).min();
            let (plain, after) = match next_special {
                Some((p, len, id)) => {
                    let plain = &rest[..p];
                    self.encode_plain(plain, &mut out);
                    out.push(id);
                    (None::<&str>, &rest[p + len..])
                }
                None => {
                    self.encode_plain(rest, &mut out);
                    (None, "")
                }
            };
            let _ = plain;
            rest = after;
        }
        out
    }

    fn encode_plain(&self, text: &str, out: &mut Vec<u32>) {
        let mut words: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut kind = 0; // 1 letters, 2 other
        for ch in text.chars() {
            let k = if ch.is_alphabetic() {
                1
            } else if ch.is_ascii_digit() {
                3
            } else if ch == ' ' {
                0
            } else {
                2
            };
            let starts_new = match k {
                0 => true,
                3 => true,
                _ => !(kind == k || (kind == 0 && cur == " ")),
            };
            if starts_new && !cur.is_empty() && !(k != 0 && cur == " ") {
                words.push(std::mem::take(&mut cur));
            }
            cur.push(ch);
            kind = k;
        }
        if !cur.is_empty() {
            words.push(cur);
        }
        for w in words {
            let mapped: String = w.bytes().map(|b| self.byte_enc[b as usize]).collect();
            out.extend(self.bpe(&mapped));
        }
    }

    pub fn decode(&self, ids: &[u32]) -> String {
        let mut bytes = Vec::new();
        for &id in ids {
            let Some(t) = self.rev.get(id as usize) else { continue };
            if self.special.values().any(|x| *x == id) {
                continue;
            }
            for ch in t.chars() {
                if let Some(b) = self.byte_dec.get(&ch) {
                    bytes.push(*b);
                }
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Instruct-model chat template for a single user turn.
    pub fn chat_prompt(&self, user: &str) -> Vec<u32> {
        self.encode(&format!("<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n"))
    }
}
