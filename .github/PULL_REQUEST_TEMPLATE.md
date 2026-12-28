## Summary
Describe the changes and motivation.

## Verification Checklist
- [ ] Compiles cleanly with zero warnings (`-std=c11 -Wall -Wextra -Werror -Wformat=2 -Wshadow`)
- [ ] `make all test` passes (`48/48` security/concurrency vectors, Dudect, DAD swaps, 4T contention)
- [ ] `make check-hardening` confirms Full RELRO, `BIND_NOW`, NX stack, `AV_API`-only exports
- [ ] `make sanitize` passes ASan + UBSan across the full suite and 100,000-iteration fuzz campaign
- [ ] `formal/aufheber_visor_invariants.smt2` (`12/12 unsat`) and `formal/verify_invariants_symbolic.py` pass
- [ ] No external runtime dependencies added to the C11 core library
