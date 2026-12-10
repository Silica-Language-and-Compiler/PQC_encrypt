"""The scenarios of tests/pqnoise_kat, shared by gen_runner.py (which writes them into the Silica runner) and
expected.py (which runs them through the Python reference).

A scenario is one handshake between an initiator and a responder, each set up on its own, so that the two can
be made to disagree. Every number is the multiplier of a byte pattern, never a key itself:

  name            the first word of every line the scenario prints
  pat_i, pat_r    the pattern each side runs: 1 pqKK, 2 pqIK
  si, sr          the seeds of the long-term key pairs: d = pattern(32, s, 1), z = pattern(32, s, 7)
  pi              the seed of the key the initiator takes to be the responder's (sr, unless they disagree)
  pr              the seed of the key the responder takes to be the initiator's (pqKK only)
  ki, kr          the SEEC keys: pattern(32, k, 9)
  gi, gn_i        the initiator's prologue: pattern(gn_i, gi, 2); gr, gn_r the responder's
  r1, r2          the random bytes before SEEC: pattern(96, r, 4)
  n1, n2          the lengths of the payloads: pattern(n1, 7, 3) and pattern(n2, 5, 6)
  l1, l2          the lengths of the message buffers, or -1 for the length the payload needs
  flip1, flip2    the offset of a byte of message 1 or 2 whose lowest bit is changed on the way, or -1
  poke            0 nothing; 1 the responder's key, as the initiator holds it, has a coefficient that is not
                  below q; 2 the same for the initiator's ephemeral key as the responder holds it after
                  message 1; 3 the same for the initiator's own long-term encapsulation key (and, in pqKK,
                  for the copy the responder was given)
  verbose         1: print every message, key and payload; 0: print answers and handshake hashes only
  transport       1: go on to transport messages and their refusals
  t1, t2          the lengths of the transport messages of each direction

pattern(n, m, a) is the n bytes (m * i + a) mod 256.
"""

FIELDS = ["pat_i", "pat_r", "si", "sr", "pi", "pr", "ki", "kr", "gi", "gn_i", "gr", "gn_r", "r1", "r2", "n1", "n2",
          "l1", "l2", "flip1", "flip2", "poke", "verbose", "transport", "t1", "t2"]

KK, IK = 1, 2
PAY_1 = {KK: 3136, IK: 4720}
PAY_2 = 3152


def scenario(name, pattern, **changes):
    c = dict(name=name, pat_i=pattern, pat_r=pattern, si=3, sr=5, pi=5, pr=3, ki=13, kr=17, gi=0, gn_i=0, gr=0,
             gn_r=0, r1=19, r2=23, n1=0, n2=0, l1=-1, l2=-1, flip1=-1, flip2=-1, poke=0, verbose=0, transport=0,
             t1=0, t2=0)
    unknown = set(changes) - set(c)
    assert not unknown, unknown
    c.update(changes)
    return c


def build():
    out = [
        # Whole handshakes and sessions, every byte printed.
        scenario("kk_plain", KK, verbose=1, transport=1, t1=0, t2=1),
        scenario("kk_full", KK, si=7, sr=11, pi=11, pr=7, ki=29, kr=31, gi=3, gn_i=11, gr=3, gn_r=11, r1=37, r2=41,
                 n1=50, n2=33, verbose=1, transport=1, t1=40, t2=25),
        scenario("ik_plain", IK, verbose=1, transport=1, t1=0, t2=1),
        scenario("ik_full", IK, si=7, sr=11, pi=11, pr=7, ki=29, kr=31, gi=3, gn_i=11, gr=3, gn_r=11, r1=37, r2=41,
                 n1=120, n2=33, verbose=1, transport=1, t1=40, t2=25),
        # The longest messages Noise allows.
        scenario("kk_longest", KK, n1=65535 - 16 - PAY_1[KK], n2=65535 - 16 - PAY_2),
        scenario("ik_longest", IK, n1=65535 - 16 - PAY_1[IK], n2=65535 - 16 - PAY_2),
    ]
    for tag, p in (("kk", KK), ("ik", IK)):
        base = dict(n1=20, n2=20, gi=3, gn_i=5, gr=3, gn_r=5)
        last_1, last_2 = PAY_1[p] + 20 + 15, PAY_2 + 20 + 15
        # A byte of message 1 changed on the way: in the ciphertext, the ephemeral key, the payload, the tag.
        places = [0, 1567, 1568, 3135, PAY_1[p], last_1 - 16, last_1]
        if p == IK:
            places += [3136, 4703, 4704, 4719]  # the sealed long-term key and its tag
        for at in places:
            out.append(scenario(f"{tag}_message_1_byte_{at}", p, flip1=at, **base))
        # A byte of message 2 changed on the way.
        for at in [0, 1567, 1568, 3135, 3136, 3151, PAY_2, last_2 - 16, last_2]:
            out.append(scenario(f"{tag}_message_2_byte_{at}", p, flip2=at, **base))
        # The two sides disagree about a key or the prologue.
        out.append(scenario(f"{tag}_initiator_has_wrong_responder_key", p, pi=43, **base))
        if p == KK:
            out.append(scenario(f"{tag}_responder_has_wrong_initiator_key", p, pr=43, **base))
        out.append(scenario(f"{tag}_prologues_differ", p, **{**base, "gr": 4}))
        out.append(scenario(f"{tag}_prologue_lengths_differ", p, **{**base, "gn_r": 6}))
        out.append(scenario(f"{tag}_one_prologue_empty", p, **{**base, "gn_i": 0}))
        # Keys that fail the check of FIPS 203 section 7.2.
        for poke in (1, 2, 3):
            out.append(scenario(f"{tag}_bad_key_{poke}", p, poke=poke, **base))
        # Message buffers of lengths no message has.
        out.append(scenario(f"{tag}_message_1_one_short", p, l1=PAY_1[p] + 15))
        out.append(scenario(f"{tag}_message_1_too_long", p, l1=65536))
        out.append(scenario(f"{tag}_message_2_one_short", p, l2=PAY_2 + 15))
        out.append(scenario(f"{tag}_message_2_too_long", p, l2=65536))
    # The two sides run different patterns.
    out.append(scenario("initiator_kk_responder_ik", KK, pat_r=IK, n1=1600, n2=20))
    out.append(scenario("initiator_ik_responder_kk", IK, pat_r=KK, n1=20, n2=20))
    return out


SCENARIOS = build()
