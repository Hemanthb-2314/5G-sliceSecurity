"""
experiments/evaluation_validity.py
==================================
Checks a reviewer would run before trusting the detection results.
Run from the repo root after `python run_pipeline.py --train-only`:

    python experiments/evaluation_validity.py

It reports:
  1. how many packets labelled "attack" contain any attack indicator
  2. train/test overlap of exact feature vectors (memorisation)
  3. simple baselines vs the federated model on the same test split
  4. local-only training (does any slice need the others?)
  5. whether NEW attack requests (not in the capture) are detected
"""

import os
import sys

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from features import FEATURE_NAMES, decode_hex_payload, extract_features, extract_iocs  # noqa: E402
from model import load_model  # noqa: E402

NEW_ATTACKS = {
    "NRF discovery with $ne": b'GET /nnrf-disc/v1/nf-instances?target-nf-type={"$ne":null}'
                              b'&requester-nf-type=AMF HTTP/1.1\r\nHost: 127.0.0.10:8000\r\n\r\n',
    "NRF discovery with $regex": b'GET /nnrf-disc/v1/nf-instances?target-nf-type={"$regex":".*"}'
                                 b'&requester-nf-type=SMF HTTP/1.1\r\nHost: 127.0.0.10:7777\r\n\r\n',
}


def is_request(p: bytes) -> bool:
    return p.startswith((b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE "))


def main():
    # 1. label quality of the attack capture
    rows = [decode_hex_payload(r) for r in pd.read_csv("malicious_data.csv")["raw"]]
    with_ioc = sum(1 for p in rows if extract_iocs(p))
    uniq_req = {p for p in rows if is_request(p)}
    print(f"[1] attack-labelled packets with any attack indicator: {with_ioc}/{len(rows)} "
          f"({with_ioc / len(rows):.1%})")
    print(f"    attack HTTP requests: {sum(map(is_request, rows))} rows, {len(uniq_req)} distinct")

    # same per-slice split as fl_trainer.py
    splits = []
    for s in range(3):
        df = pd.read_csv(f"data/slice_{s}.csv")
        X, y = df[FEATURE_NAMES].values.astype(np.float32), df["label"].values
        splits.append(train_test_split(X, y, test_size=0.2, stratify=y, random_state=42))
    Xtr = np.vstack([s[0] for s in splits]); Xte = np.vstack([s[1] for s in splits])
    ytr = np.concatenate([s[2] for s in splits]); yte = np.concatenate([s[3] for s in splits])

    # 2. memorisation
    seen = {r.tobytes() for r in Xtr}
    overlap = np.mean([r.tobytes() in seen for r in Xte])
    distinct = len({r.tobytes() for r in np.vstack([Xtr, Xte])})
    print(f"[2] test rows whose exact feature vector is also in train: {overlap:.1%} "
          f"({distinct} distinct vectors in {len(Xtr) + len(Xte)} rows)")

    # 3. baselines vs federated model
    model = load_model()
    with torch.no_grad():
        p_fl = torch.softmax(model(torch.tensor(Xte)), 1)[:, 1].numpy()
    lr = LogisticRegression(max_iter=2000).fit(Xtr, ytr)
    rf = RandomForestClassifier(n_estimators=200, random_state=0).fit(Xtr, ytr)
    print("[3] pooled test set")
    for name, prob, thr in (("federated MLP", p_fl, model.threshold),
                            ("logistic regression", lr.predict_proba(Xte)[:, 1], 0.5),
                            ("random forest", rf.predict_proba(Xte)[:, 1], 0.5)):
        print(f"    {name:<20} F1={f1_score(yte, prob >= thr):.3f}  AUC={roc_auc_score(yte, prob):.3f}")
    top = sorted(zip(rf.feature_importances_, FEATURE_NAMES), reverse=True)[:3]
    print("    random forest top features:", ", ".join(f"{n} ({v:.2f})" for v, n in top))

    # 4. local-only training
    print("[4] random forest trained on one slice, F1 on each slice's test set")
    for a in range(3):
        clf = RandomForestClassifier(n_estimators=200, random_state=0).fit(splits[a][0], splits[a][2])
        print(f"    train slice {a}: " + "  ".join(
            f"s{b}={f1_score(splits[b][3], clf.predict(splits[b][1])):.3f}" for b in range(3)))

    # 5. attacks the model has not seen
    print(f"[5] new attack requests (federated model, threshold {model.threshold:.2f})")
    probes = dict(NEW_ATTACKS)
    probes.update({f"capture request {i}: {p.split(b' ')[1][:40].decode()}": p
                   for i, p in enumerate(sorted(uniq_req), 1)})
    for name, p in probes.items():
        with torch.no_grad():
            prob = torch.softmax(model(torch.tensor(extract_features(p, 1)).unsqueeze(0)), 1)[0, 1].item()
        print(f"    {name:<62} p(attack)={prob:.3f}  {'DETECTED' if prob >= model.threshold else 'missed'}")


if __name__ == "__main__":
    main()
