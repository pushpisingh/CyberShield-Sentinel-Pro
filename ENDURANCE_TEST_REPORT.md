# Service Endurance Test Report (v1.2.0)

**Runner:** [scripts/endurance_test.py](scripts/endurance_test.py)  
**Actual Completed Duration:** **`15.45 seconds`** (8 samples — NOT represented as a 30-min/1h/8h/24h soak test).

| Metric | Measured Value |
|---|---:|
| Samples collected | `8` |
| Average RSS memory | `33.19 MB` |
| Peak RSS memory | `33.20 MB` |
| RSS growth across run | **`+0.06 MB`** |
| Average CPU | **`0.29%`** |
| Peak CPU | **`0.80%`** |
| Final thread count | `1` |
| Possible memory leak flagged | **`false`** |

For extended 30-minute, 1-hour, 8-hour, or 24-hour soak testing run:
```powershell
python scripts/endurance_test.py --seconds 3600
```
