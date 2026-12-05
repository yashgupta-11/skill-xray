# Fetches MaliciousSkillBench at pinned revisions, checks every file against a pinned SHA-256,
# and writes one JSONL per split for the benchmark harness (scripts/bench.ts).
#
#   uv run --no-project --with pyarrow python -I bench/fetch_msb.py [--packages]
#
# Output (git-ignored): .cache/bench/msb/<protocol>/{train,validation,test}.jsonl with one
# {"id", "label", "source", "text"} object per line, label 1 malicious and 0 benign.
# --packages also downloads the package archives of the held-out test sources (SRC009,
# SRC011, SRC012: real malicious skill packages with their bundled scripts, kept compressed
# and read in memory by the harness; never run). --train-packages adds three small train-side
# archives for tuning.
#
# Hugging Face holds the text and splits (CC BY 4.0, revision d4b42ce5); GitHub holds the
# package archives (commit 893afd60). Both are pinned so anyone gets the same bytes.

import hashlib
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", ".cache", "bench", "msb")
HF = "https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench/resolve/d4b42ce5766a6e0359c987cf59c1007cb3795a90/"
GH = "https://raw.githubusercontent.com/protectskills/MaliciousSkillBench/893afd609be22a2dfac5a2b94bbebb4eeb99515e/packages/"

HF_FILES = {
    "primary.parquet": "1d6382017f259bde0b699d402318f3c03f16b2e8ed2363a346b77a5465f06a06",
    "splits/source_disjoint.parquet": "9fae37c53b6ad47070d118e9bc4cdafd82c416a68b7e74847b4e0dd9d66bd276",
    "splits/m_structural_disjoint.parquet": "f6456f678910170bc2203998d1823842112bba5d5036859f58ea409c292a34d8",
}
# From packages/SHA256SUMS.txt at the pinned commit.
PACKAGES = {
    "SRC009_packages.tar.gz": "10bf2de3d35b50a3c8888356831d43b4963f61f726cab931aeab33ecd60c882f",
    "SRC011_artifacts.tar.gz": "db2da0e76041c73826e604453544bc0c3d3c7ce3c90c6db62e3dddcc23f9468a",
    "SRC012_artifacts.tar.gz": "b57c3663d9d943802bdb341659ba8e0cd0ffa4befcac407e268f4a8ad9a6398d",
    "package_manifest.csv": "0225ebe52782dae384ca6eb622566021c9c6b309867d65a8f1007d516242096a",
}
# Train-side sources (tuning only): small archives used to tune the static rules on bundled
# scripts. --train-packages fetches them.
TRAIN_PACKAGES = {
    "SRC002_packages.tar.gz": "bf2532cb0e7fd3a76a2cf1bbb53cff1cd77fe67b3f152f802c084ef196860ed5",
    "SRC006_packages.tar.gz": "b2a8d1f54918bbd9f9b69e869e4914dd7416cf166b3d351a75a55c87f355bc56",
    "SRC013_packages.tar.gz": "6e6f769319d5f6d0d0add1588690e2fcd12ca9e3d2364d2acf580225cff98230",
}
PROTOCOLS = {"source_disjoint": "splits/source_disjoint.parquet", "m_structural_disjoint": "splits/m_structural_disjoint.parquet"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(base, name, want, dest_dir):
    dest = os.path.join(dest_dir, name.replace("/", "_"))
    if not (os.path.exists(dest) and sha256(dest) == want):
        os.makedirs(dest_dir, exist_ok=True)
        req = urllib.request.Request(base + name, headers={"User-Agent": "skill-xray-bench"})
        with urllib.request.urlopen(req, timeout=120) as r, open(dest + ".part", "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                f.write(b)
        os.replace(dest + ".part", dest)
    got = sha256(dest)
    if got != want:
        sys.exit(f"checksum mismatch for {name}: {got}")
    return dest


def main():
    import pyarrow.parquet as pq

    raw = os.path.join(OUT, "raw")
    paths = {n: fetch(HF, n, h, raw) for n, h in HF_FILES.items()}
    prim = pq.read_table(paths["primary.parquet"], columns=["benchmark_id", "label", "skill_text", "public_skill_text", "source_id"]).to_pylist()
    by_id = {r["benchmark_id"]: r for r in prim}
    for proto, split_file in PROTOCOLS.items():
        rows = pq.read_table(paths[split_file]).to_pylist()
        outs = {}
        for s in rows:
            split = s["split"]
            if split not in ("train", "validation", "test"):
                continue
            p = by_id[s["benchmark_id"]]
            text = p["skill_text"] if p["skill_text"] is not None else p["public_skill_text"]
            if text is None:
                continue
            outs.setdefault(split, []).append({"id": p["benchmark_id"], "label": int(p["label"]), "source": p["source_id"], "text": text})
        d = os.path.join(OUT, proto)
        os.makedirs(d, exist_ok=True)
        for split, items in outs.items():
            with open(os.path.join(d, split + ".jsonl"), "w") as f:
                for it in items:
                    f.write(json.dumps(it, ensure_ascii=False) + "\n")
            mal = sum(1 for i in items if i["label"] == 1)
            print(f"{proto}/{split}: {len(items)} ({mal} malicious, {len(items) - mal} benign)")
    if "--packages" in sys.argv:
        pk = os.path.join(OUT, "packages")
        for n, h in PACKAGES.items():
            fetch(GH, n, h, pk)
            print("package archive", n, "ok")
    if "--train-packages" in sys.argv:
        pk = os.path.join(OUT, "packages")
        for n, h in TRAIN_PACKAGES.items():
            fetch(GH, n, h, pk)
            print("train package archive", n, "ok")


if __name__ == "__main__":
    main()
