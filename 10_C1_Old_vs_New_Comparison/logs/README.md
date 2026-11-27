# Terrapin C1 comparison - log index

All results are derived from the log text itself. `data/results.csv` is the
machine readable index; `report.md` is the analysis.

## Layout

```
logs/
  01-old-implementations--openssh-9.5p1-server/   paper versions, old server
  02-new-clients--openssh-9.5p1-server/           new clients, old server
  03-new-clients--openssh-10.6p2-server/          new clients, new server

evidence/
  <same three groups>/<implementation>/           cleaned, readable excerpts
```

Inside each implementation directory the file name keeps the original
`run_<primitive>_<n>_<library>` id and adds the primitive name, e.g.
`run_4_1_6__snd-decrease.log`.

## Naming

`run_{primitive}_{n}_{library}`

* `primitive` 1 RcvIncrease, 2 RcvDecrease, 3 SndIncrease, 4 SndDecrease
* `n` is the manipulation size. All logs here use `n = 1`.
* `library` selects the client implementation:

| id | old logs | id | new logs |
| -- | -------- | -- | -------- |
| 1 | AsyncSSH 2.13.2 | 7 | AsyncSSH 2.24.1 |
| 2 | Dropbear 2022.83 | 8 | Dropbear 2026.94 |
| 3 | libssh 0.10.5 | 9 | libssh 0.12.2 |
| 4 | OpenSSH 9.4p1 | 10 | OpenSSH 10.6p2 |
| 5 | OpenSSH 9.5p1 | 11 | PuTTY 0.85 |
| 6 | PuTTY 0.79 | | |

`logs/` contains the original bytes (including progress bars).
`evidence/` strips the carriage-return progress updates, collapses repeated
lines, and puts the classification at the top.
