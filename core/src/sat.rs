//! sat-v1 tooling (outside consensus): a WalkSAT local-search solver for
//! workers and a planted-instance generator for demos and benchmarks. The
//! consensus check itself is `state::sat_check` (linear in formula size).

/// Deterministic xorshift64* PRNG (reproducible runs; not for keys).
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Encode an assignment (index 1..=n) as sat-v1 hex.
pub fn encode_assignment(n: u64, val: &[bool]) -> String {
    let mut bytes = vec![0u8; n.div_ceil(8) as usize];
    for k in 1..=n as usize {
        if val[k] {
            bytes[(k - 1) / 8] |= 1 << ((k - 1) % 8);
        }
    }
    hex::encode(bytes)
}

/// WalkSAT with noise 0.5 and random restarts. Returns a satisfying
/// assignment as sat-v1 hex, or None if the flip budget is exhausted.
pub fn solve(n: u64, clauses: &[Vec<i64>], seed: u64) -> Option<String> {
    solve_budget(n, clauses, seed, 200_000_000)
}

pub fn solve_budget(n: u64, clauses: &[Vec<i64>], seed: u64, max_flips: u64) -> Option<String> {
    let n = n as usize;
    let mut rng = Rng::new(seed);
    // occurrence lists
    let mut occ: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (ci, c) in clauses.iter().enumerate() {
        for &l in c {
            occ[l.unsigned_abs() as usize].push(ci);
        }
    }
    let lit_true = |val: &[bool], l: i64| if l > 0 { val[l as usize] } else { !val[(-l) as usize] };
    let mut flips = 0u64;
    let restart_every = (50 * n as u64).max(100_000);
    while flips < max_flips {
        let mut val: Vec<bool> = (0..=n).map(|_| rng.next() & 1 == 1).collect();
        let mut nsat: Vec<u32> = clauses.iter().map(|c| c.iter().filter(|&&l| lit_true(&val, l)).count() as u32).collect();
        let mut unsat: Vec<usize> = (0..clauses.len()).filter(|&i| nsat[i] == 0).collect();
        let mut pos: Vec<usize> = vec![usize::MAX; clauses.len()];
        for (i, &c) in unsat.iter().enumerate() {
            pos[c] = i;
        }
        let mut local = 0u64;
        while local < restart_every && flips < max_flips {
            if unsat.is_empty() {
                return Some(encode_assignment(n as u64, &val));
            }
            let c = unsat[rng.below(unsat.len() as u64) as usize];
            // break count: clauses that become unsat if v flips
            let breaks = |v: usize, val: &[bool], nsat: &[u32]| -> usize {
                occ[v].iter().filter(|&&ci| nsat[ci] == 1 && clauses[ci].iter().any(|&l| l.unsigned_abs() as usize == v && lit_true(val, l))).count()
            };
            let var = if rng.below(2) == 0 {
                clauses[c][rng.below(clauses[c].len() as u64) as usize].unsigned_abs() as usize
            } else {
                let mut best = (usize::MAX, 0usize);
                for &l in &clauses[c] {
                    let v = l.unsigned_abs() as usize;
                    let b = breaks(v, &val, &nsat);
                    if b < best.0 {
                        best = (b, v);
                    }
                }
                best.1
            };
            // flip and update counts
            val[var] = !val[var];
            for &ci in &occ[var] {
                let mut now = 0u32;
                for &l in &clauses[ci] {
                    if lit_true(&val, l) {
                        now += 1;
                    }
                }
                let was = nsat[ci];
                nsat[ci] = now;
                if was == 0 && now > 0 {
                    let p = pos[ci];
                    let last = *unsat.last().unwrap();
                    unsat.swap_remove(p);
                    if p < unsat.len() {
                        pos[last] = p;
                    }
                    pos[ci] = usize::MAX;
                } else if was > 0 && now == 0 {
                    pos[ci] = unsat.len();
                    unsat.push(ci);
                }
            }
            flips += 1;
            local += 1;
        }
    }
    None
}

/// Random k-SAT instance with a planted solution (so it is satisfiable).
/// Returns (clauses, planted assignment hex). Ratio m/n ~ 4.2 for 3-SAT is hard.
pub fn planted(n: u64, m: usize, k: usize, seed: u64) -> (Vec<Vec<i64>>, String) {
    let mut rng = Rng::new(seed);
    let sol: Vec<bool> = (0..=n).map(|_| rng.next() & 1 == 1).collect();
    let mut clauses = Vec::with_capacity(m);
    while clauses.len() < m {
        let mut c: Vec<i64> = Vec::with_capacity(k);
        while c.len() < k {
            let v = 1 + rng.below(n) as i64;
            if c.iter().any(|x| x.abs() == v) {
                continue;
            }
            c.push(if rng.next() & 1 == 1 { v } else { -v });
        }
        if c.iter().any(|&l| if l > 0 { sol[l as usize] } else { !sol[(-l) as usize] }) {
            clauses.push(c);
        }
    }
    (clauses, encode_assignment(n, &sol))
}

/// DIMACS text for a formula.
pub fn to_dimacs(n: u64, clauses: &[Vec<i64>]) -> String {
    let mut s = format!("p cnf {n} {}\n", clauses.len());
    for c in clauses {
        for l in c {
            s.push_str(&l.to_string());
            s.push(' ');
        }
        s.push_str("0\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::sat_check;

    #[test]
    fn walksat_solves_planted() {
        let (cl, planted_sol) = planted(200, 840, 3, 7);
        assert!(sat_check(200, &cl, &planted_sol));
        let s = solve(200, &cl, 1).expect("solved");
        assert!(sat_check(200, &cl, &s));
    }
}
