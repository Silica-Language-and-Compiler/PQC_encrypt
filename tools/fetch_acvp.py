#!/usr/bin/env python3
# Copyright 2026 The PQC_encrypt authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Fetch NIST's published test vectors and keep the cases this extension can run: tests/acvp/vectors/*.json.

Sources
  - The sample vector sets of NIST's ACVP server (github.com/usnistgov/ACVP-Server, gen-val/json-files), at the
    commit COMMIT below. A set's internalProjection.json holds each case's inputs and its expected results.
  - For AES-256-GCM, the CAVP file gcmtestvectors.zip from csrc.nist.gov (checked against ZIP_SHA256), because
    the ACVP sample set for AES-GCM holds 128-bit keys only.

What is kept is what applies to the CNSA 2.0 parameter sets and to this extension's interfaces. `python3
tools/fetch_acvp.py` writes the files and prints, for each set, how many cases were kept and why the others were
not. The same account is in tests/acvp/vectors/MANIFEST.json. Downloads are kept in build/acvp_cache.

The files are data NIST published. Nothing in them is executed.
"""
import hashlib
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "acvp" / "vectors"
CACHE = ROOT / "build" / "acvp_cache"

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
RAW = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/" + COMMIT + "/gen-val/json-files/"
ZIP_URL = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip"
ZIP_SHA256 = "f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023"

MANIFEST = {"acvp_server_commit": COMMIT, "gcm_zip": ZIP_URL, "gcm_zip_sha256": ZIP_SHA256, "sets": {}}


def download(url, name):
    path = CACHE / name
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(url, headers={"User-Agent": "curl"})
        with urllib.request.urlopen(request, timeout=120) as response:
            path.write_bytes(response.read())
    return path.read_bytes()


def groups(name):
    return json.loads(download(RAW + name + "/internalProjection.json", name + ".json"))["testGroups"]


def low(text):
    return text.lower()


def write(name, source, data, kept, left_out):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (name + ".json")).write_text(json.dumps({"source": source, **data}, indent=0, sort_keys=True) + "\n")
    MANIFEST["sets"][name] = {"source": source, "kept": kept, "left_out": left_out}
    print(f"{name}: kept {kept}")
    for why, n in left_out.items():
        print(f"    left out {n}: {why}")


def aes_ecb():
    aft, mct, other = [], [], 0
    decrypt_mct = 0
    for g in groups("ACVP-AES-ECB-1.0"):
        if g["keyLen"] != 256:
            other += len(g["tests"])
            continue
        for t in g["tests"]:
            if g["testType"] == "AFT":
                aft.append({"id": t["tcId"], "direction": g["direction"], "key": low(t["key"]), "pt": low(t["pt"]), "ct": low(t["ct"])})
            elif g["direction"] == "encrypt":
                mct.append({"id": t["tcId"], "key": low(t["key"]), "pt": low(t["pt"]),
                            "results": [{k: low(r[k]) for k in ("key", "pt", "ct")} for r in t["resultsArray"]]})
            else:
                decrypt_mct += 1
    write("aes_ecb", "ACVP-AES-ECB-1.0", {"aft": aft, "mct": mct},
          {"single blocks (AFT)": len(aft), "Monte Carlo, encrypt (MCT)": len(mct)},
          {"128-bit and 192-bit keys, which CNSA 2.0 does not use": other,
           "Monte Carlo, decrypt: pqc_aes256_gcm has no block decryption, which AES-GCM does not need": decrypt_mct})


def rsp_cases(text):
    """The cases of a CAVP .rsp file: each a dict of its fields, with the bracketed settings in force."""
    settings, case = {}, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            key, _, value = line[1:-1].partition(" = ")
            settings[key] = int(value)
        elif line.startswith("Count = "):
            case = dict(settings)
            case["Count"] = int(line[8:])
        elif case is not None and line == "FAIL":
            case["FAIL"] = True
        elif case is not None and " = " in line or (case is not None and line.endswith(" =")):
            key, _, value = line.partition(" =")
            case[key] = value.strip().lower()
        elif case is not None and not line:
            yield case
            case = None
    if case is not None:
        yield case


def aes_gcm():
    blob = download(ZIP_URL, "gcmtestvectors.zip")
    if hashlib.sha256(blob).hexdigest() != ZIP_SHA256:
        sys.exit("gcmtestvectors.zip is not the file this tool was written for")
    archive = zipfile.ZipFile(io.BytesIO(blob))
    kept, other = {"encrypt": [], "decrypt": []}, 0
    for direction, member in (("encrypt", "gcmEncryptExtIV256.rsp"), ("decrypt", "gcmDecrypt256.rsp")):
        for c in rsp_cases(archive.read(member).decode("ascii")):
            if c["IVlen"] != 96 or c["Taglen"] != 128:
                other += 1
                continue
            kept[direction].append({"id": f'{direction[0]}{c["PTlen"]}.{c["AADlen"]}.{c["Count"]}', "key": c["Key"], "iv": c["IV"],
                                    "aad": c["AAD"], "ct": c["CT"], "tag": c["Tag"], "pt": c.get("PT", ""), "fail": c.get("FAIL", False)})
    write("aes_gcm", "CAVP gcmtestvectors.zip: gcmEncryptExtIV256.rsp, gcmDecrypt256.rsp", kept,
          {"encrypt": len(kept["encrypt"]), "decrypt": len(kept["decrypt"])},
          {"nonces that are not 96 bits or tags that are not 128 bits: pqc_aes256_gcm offers only those lengths": other})


def sha(name, source):
    aft, mct, bits, large = [], [], 0, 0
    for g in groups(source):
        for t in g["tests"]:
            if g["testType"] == "AFT":
                if t["len"] % 8:
                    bits += 1
                else:
                    aft.append({"id": t["tcId"], "msg": low(t["msg"])[: t["len"] // 4], "md": low(t["md"])})
            elif g["testType"] == "MCT":
                mct.append({"id": t["tcId"], "version": g["mctVersion"], "seed": low(t["msg"]), "results": [low(r["md"]) for r in t["resultsArray"]]})
            else:
                large += 1
    write(name, source, {"aft": aft, "mct": mct}, {"messages (AFT)": len(aft), "Monte Carlo (MCT)": len(mct)},
          {"messages whose length is not a whole number of bytes: the hash modules take bytes": bits,
           "large data tests, of 1 GiB and more each": large})


def hmac(name, source):
    cases = [{"id": t["tcId"], "key": low(t["key"]), "msg": low(t["msg"]), "mac": low(t["mac"])} for g in groups(source) for t in g["tests"]]
    write(name, source, {"cases": cases}, {"cases": len(cases)}, {})


def mlkem():
    data = {"keygen": [], "encap": [], "decap": [], "ek_check": [], "dk_check": []}
    other = 0
    for g in groups("ML-KEM-keyGen-FIPS203"):
        if g["parameterSet"] != "ML-KEM-1024":
            other += len(g["tests"])
            continue
        data["keygen"] += [{"id": t["tcId"], "d": low(t["d"]), "z": low(t["z"]), "ek": low(t["ek"]), "dk": low(t["dk"])} for t in g["tests"]]
    for g in groups("ML-KEM-encapDecap-FIPS203"):
        if g["parameterSet"] != "ML-KEM-1024":
            other += len(g["tests"])
            continue
        for t in g["tests"]:
            if g["function"] == "encapsulation":
                data["encap"].append({"id": t["tcId"], "ek": low(t["ek"]), "m": low(t["m"]), "c": low(t["c"]), "k": low(t["k"])})
            elif g["function"] == "decapsulation":
                data["decap"].append({"id": t["tcId"], "dk": low(t["dk"]), "c": low(t["c"]), "k": low(t["k"]), "reason": t["reason"]})
            elif g["function"] == "encapsulationKeyCheck":
                data["ek_check"].append({"id": t["tcId"], "ek": low(t["ek"]), "passed": t["testPassed"], "reason": t["reason"]})
            else:
                data["dk_check"].append({"id": t["tcId"], "dk": low(t["dk"]), "passed": t["testPassed"], "reason": t["reason"]})
    write("mlkem1024", "ML-KEM-keyGen-FIPS203, ML-KEM-encapDecap-FIPS203", data, {k: len(v) for k, v in data.items()},
          {"ML-KEM-512 and ML-KEM-768, which CNSA 2.0 does not use": other})


def mldsa():
    data = {"keygen": [], "siggen": [], "sigver": []}
    other = internal = prehash = 0
    for g in groups("ML-DSA-keyGen-FIPS204"):
        if g["parameterSet"] != "ML-DSA-87":
            other += len(g["tests"])
            continue
        data["keygen"] += [{"id": t["tcId"], "seed": low(t["seed"]), "pk": low(t["pk"]), "sk": low(t["sk"])} for t in g["tests"]]
    for source in ("ML-DSA-sigGen-FIPS204", "ML-DSA-sigVer-FIPS204"):
        for g in groups(source):
            n = len(g["tests"])
            if g["parameterSet"] != "ML-DSA-87":
                other += n
            elif g["signatureInterface"] == "internal":
                internal += n
            elif g["preHash"] != "pure":
                prehash += n
            else:
                for t in g["tests"]:
                    common = {"id": t["tcId"], "message": low(t["message"]), "context": low(t["context"]), "signature": low(t["signature"])}
                    if source.endswith("sigVer-FIPS204"):
                        data["sigver"].append({**common, "pk": low(t["pk"]), "passed": t["testPassed"], "reason": t["reason"]})
                    elif g["deterministic"]:
                        data["siggen"].append({**common, "sk": low(t["sk"])})
                    else:
                        # pqc_mldsa87 draws rnd itself, so the signature cannot be made again; it can be verified.
                        data["sigver"].append({**common, "pk": low(t["pk"]), "passed": True, "reason": "a hedged signature from the signature generation set"})
    write("mldsa87", "ML-DSA-keyGen-FIPS204, ML-DSA-sigGen-FIPS204, ML-DSA-sigVer-FIPS204", data, {k: len(v) for k, v in data.items()},
          {"ML-DSA-44 and ML-DSA-65, which CNSA 2.0 does not use": other,
           "the internal interface (Sign_internal, Verify_internal, and with mu given): pqc_mldsa87 offers ML-DSA.Sign and ML-DSA.Verify, which call them": internal,
           "HashML-DSA (pre-hash): pqc_mldsa87 offers pure ML-DSA only": prehash})


def lms():
    cases = []
    for source in ("LMS-sigVer-1.0", "LMS-sigVer-SP800-208"):
        for g in groups(source):
            for t in g["tests"]:
                cases.append({"id": f'{source[11:]}.{t["tcId"]}', "lms": g["lmsMode"], "lmots": g["lmOtsMode"], "pub": low(g["publicKey"]),
                              "message": low(t["message"]), "signature": low(t["signature"]), "passed": t["testPassed"], "reason": t["reason"]})
    write("lms", "LMS-sigVer-1.0, LMS-sigVer-SP800-208", {"cases": cases}, {"cases": len(cases)}, {})


def main():
    aes_ecb()
    aes_gcm()
    sha("sha384", "SHA2-384-1.0")
    sha("sha512", "SHA2-512-1.0")
    hmac("hmac_sha384", "HMAC-SHA2-384-1.0")
    hmac("hmac_sha512", "HMAC-SHA2-512-1.0")
    mlkem()
    mldsa()
    lms()
    (OUT / "MANIFEST.json").write_text(json.dumps(MANIFEST, indent=2) + "\n")


if __name__ == "__main__":
    main()
