# IP-ID scan results

Generated 2026-12-11 16:06 UTC from 2 scan run(s) and 1 lifetime run(s).
T = 1000, at least 3 replies per source.

## Response rates

| group | probed | responded | responded_pct | responded_icmp_pct | responded_syn_pct | responded_synack_pct | full_set_replied |
|---|---|---|---|---|---|---|---|
| random | 100000 | 11061 | 11.1 | 10.2 | 3.0 | 0.0 | 11057 |
| tranco | 6371 | 6035 | 94.7 | 74.6 | 92.3 | 0.0 | 6035 |

## IP-ID mechanism (% of hosts that replied to that probe type)

| group | ptype | constant | global | per_dest | random | unknown | replied | no_reply | byteswapped |
|---|---|---|---|---|---|---|---|---|---|
| random | icmp | 13.2 | 2.7 | 54.8 | 29.2 | 0.2 | 10152 | 909 | 11 |
| random | syn | 75.7 | 7.9 | 4.6 | 9.7 | 2.1 | 3072 | 7989 | 58 |
| tranco | icmp | 16.9 | 1.1 | 20.9 | 60.7 | 0.3 | 4759 | 1276 | 19 |
| tranco | syn | 90.3 | 0.2 | 0.9 | 8.3 | 0.3 | 5891 | 144 | 3 |

## Mechanism combinations across probe types

| group | combo | hosts | pct | mixed | of_hosts |
|---|---|---|---|---|---|
| random | icmp=per_dest, syn=constant | 888 | 42.1 | True | 2111 |
| random | icmp=random, syn=constant | 648 | 30.7 | True | 2111 |
| random | icmp=constant, syn=constant | 103 | 4.9 | False | 2111 |
| random | icmp=constant, syn=global | 101 | 4.8 | True | 2111 |
| random | icmp=per_dest, syn=per_dest | 95 | 4.5 | False | 2111 |
| random | icmp=constant, syn=random | 91 | 4.3 | True | 2111 |
| random | icmp=random, syn=random | 89 | 4.2 | False | 2111 |
| random | icmp=global, syn=global | 62 | 2.9 | False | 2111 |
| random | icmp=constant, syn=per_dest | 9 | 0.4 | True | 2111 |
| random | icmp=global, syn=random | 8 | 0.4 | True | 2111 |
| random | (any mixed combination) | 1762 | 83.5 | True | 2111 |
| tranco | icmp=random, syn=constant | 2691 | 58.6 | True | 4590 |
| tranco | icmp=per_dest, syn=constant | 884 | 19.3 | True | 4590 |
| tranco | icmp=constant, syn=constant | 713 | 15.5 | False | 4590 |
| tranco | icmp=random, syn=random | 161 | 3.5 | False | 4590 |
| tranco | icmp=constant, syn=random | 54 | 1.2 | True | 4590 |
| tranco | icmp=global, syn=constant | 25 | 0.5 | True | 4590 |
| tranco | icmp=per_dest, syn=per_dest | 24 | 0.5 | False | 4590 |
| tranco | icmp=global, syn=random | 14 | 0.3 | True | 4590 |
| tranco | icmp=per_dest, syn=random | 10 | 0.2 | True | 4590 |
| tranco | icmp=global, syn=global | 7 | 0.2 | False | 4590 |
| tranco | (any mixed combination) | 3685 | 80.3 | True | 4590 |

## Counter lifetime (RQ2)

| group | ptype | lifetime | tracks | pct | of_tracks | unit |
|---|---|---|---|---|---|---|
| random | icmp | <1 | 196 | 65.8 | 298 | min |
| random | icmp | 1-2 | 29 | 9.7 | 298 | min |
| random | icmp | 2-4 | 2 | 0.7 | 298 | min |
| random | icmp | 4-8 | 2 | 0.7 | 298 | min |
| random | icmp | 8-16 | 24 | 8.1 | 298 | min |
| random | icmp | 16-32 | 28 | 9.4 | 298 | min |
| random | icmp | 32-64 | 5 | 1.7 | 298 | min |
| random | icmp | 64-128 | 2 | 0.7 | 298 | min |
| random | icmp | 128-256 | 2 | 0.7 | 298 | min |
| random | icmp | >256 | 6 | 2.0 | 298 | min |
| random | icmp | unknown | 2 | 0.7 | 298 | min |
| random | syn | <1 | 2 | 28.6 | 7 | min |
| random | syn | >256 | 5 | 71.4 | 7 | min |
| tranco | icmp | <1 | 243 | 83.2 | 292 | min |
| tranco | icmp | 1-2 | 27 | 9.2 | 292 | min |
| tranco | icmp | 2-4 | 3 | 1.0 | 292 | min |
| tranco | icmp | 8-16 | 8 | 2.7 | 292 | min |
| tranco | icmp | 16-32 | 5 | 1.7 | 292 | min |
| tranco | icmp | 32-64 | 1 | 0.3 | 292 | min |
| tranco | icmp | 64-128 | 3 | 1.0 | 292 | min |
| tranco | icmp | 128-256 | 1 | 0.3 | 292 | min |
| tranco | icmp | >256 | 1 | 0.3 | 292 | min |
| tranco | syn | <1 | 4 | 25.0 | 16 | min |
| tranco | syn | 2-4 | 2 | 12.5 | 16 | min |
| tranco | syn | 8-16 | 3 | 18.8 | 16 | min |
| tranco | syn | 16-32 | 1 | 6.2 | 16 | min |
| tranco | syn | 32-64 | 1 | 6.2 | 16 | min |
| tranco | syn | 64-128 | 2 | 12.5 | 16 | min |
| tranco | syn | >256 | 3 | 18.8 | 16 | min |

## Jump size against idle time (RQ2)

| group | ptype | idle_gap | unit | n | median_jump | p90_jump | max_jump | survived_pct |
|---|---|---|---|---|---|---|---|---|
| random | icmp | 1 | min | 297 | 2531.0 | 5958.4 | 18073 | 34.0 |
| random | icmp | 2 | min | 297 | 4736.0 | 11964.6 | 65535 | 28.3 |
| random | icmp | 4 | min | 297 | 10595.0 | 30948.2 | 59683 | 26.9 |
| random | icmp | 8 | min | 297 | 15439.0 | 45091.6 | 65535 | 24.9 |
| random | icmp | 16 | min | 297 | 22897.0 | 61900.0 | 65532 | 16.2 |
| random | icmp | 32 | min | 297 | 28179.0 | 62155.2 | 65531 | 12.1 |
| random | icmp | 64 | min | 297 | 29692.0 | 60791.8 | 65535 | 15.2 |
| random | icmp | 128 | min | 13 | 1.0 | 65529.0 | 65535 | 69.2 |
| random | icmp | 256 | min | 9 | 1.0 | 33664.4 | 65522 | 77.8 |
| random | syn | 1 | min | 7 | 2.0 | 7220.6 | 13145 | 71.4 |
| random | syn | 2 | min | 7 | 1.0 | 4442.6 | 8306 | 71.4 |
| random | syn | 4 | min | 7 | 2.0 | 23007.4 | 23245 | 71.4 |
| random | syn | 8 | min | 7 | 2.0 | 22258.0 | 26842 | 71.4 |
| random | syn | 16 | min | 7 | 2.0 | 48697.0 | 60553 | 71.4 |
| random | syn | 32 | min | 7 | 2.0 | 25206.8 | 62069 | 85.7 |
| random | syn | 64 | min | 7 | 2.0 | 43653.8 | 57902 | 71.4 |
| random | syn | 128 | min | 5 | 1.0 | 2.0 | 2 | 100.0 |
| random | syn | 256 | min | 5 | 1.0 | 1.6 | 2 | 100.0 |
| tranco | icmp | 1 | min | 292 | 4024.5 | 12072.6 | 30604 | 16.8 |
| tranco | icmp | 2 | min | 292 | 8390.5 | 24187.9 | 32656 | 11.3 |
| tranco | icmp | 4 | min | 291 | 18170.0 | 49530.0 | 59709 | 8.6 |
| tranco | icmp | 8 | min | 290 | 25650.0 | 49500.8 | 63394 | 10.0 |
| tranco | icmp | 16 | min | 291 | 26273.0 | 57064.0 | 65532 | 4.8 |
| tranco | icmp | 32 | min | 292 | 28062.0 | 58485.6 | 65525 | 6.2 |
| tranco | icmp | 64 | min | 292 | 29493.0 | 56267.5 | 64750 | 5.1 |
| tranco | icmp | 128 | min | 9 | 19371.0 | 61185.8 | 64993 | 22.2 |
| tranco | icmp | 256 | min | 2 | 32761.5 | 58969.9 | 65522 | 50.0 |
| tranco | syn | 1 | min | 16 | 2.0 | 16340.0 | 62171 | 75.0 |
| tranco | syn | 2 | min | 16 | 2.0 | 15688.5 | 46771 | 81.2 |
| tranco | syn | 4 | min | 16 | 2.0 | 37879.0 | 43235 | 62.5 |
| tranco | syn | 8 | min | 16 | 2.0 | 35841.5 | 64421 | 75.0 |
| tranco | syn | 16 | min | 16 | 2.0 | 48795.0 | 63916 | 56.2 |
| tranco | syn | 32 | min | 16 | 2.0 | 47087.5 | 59172 | 68.8 |
| tranco | syn | 64 | min | 16 | 2345.0 | 36955.5 | 52509 | 50.0 |
| tranco | syn | 128 | min | 8 | 8493.5 | 54072.4 | 58971 | 50.0 |
| tranco | syn | 256 | min | 4 | 6.0 | 25719.2 | 36737 | 75.0 |

## Source runs

- `20261210-203503` (random, 100,000 targets)
- `20261210-211627` (tranco, 6,371 targets)
- `20261210-213052-lifetime` (lifetime)
