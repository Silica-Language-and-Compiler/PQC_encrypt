#!/usr/bin/env python3
"""Print the lines tests/mlkem_timing must print, other than its "time:" lines.

The keys come from the system's random source, so only the outcome of each round trip can be known in advance.
"""
for n in (1, 2, 3):
    print(f"round trip {n}: encaps pqc_done, decaps pqc_done, same secret: true")
