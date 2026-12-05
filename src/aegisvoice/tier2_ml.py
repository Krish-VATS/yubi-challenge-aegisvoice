"""Tier 2 fast CPU-only calibrated ML semantic risk scorer (word + char_wb TF-IDF)."""

from __future__ import annotations

import time
from collections.abc import Sequence

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline

from aegisvoice.canonicalizer import clean_surface
from aegisvoice.generator import generate_dataset
from aegisvoice.pii_scanner import redact_text
from aegisvoice.schemas import (
    CallAuditRequest,
    CallTurn,
    CompliancePolicy,
    GeneratedCall,
    PIIRulesConfig,
    Tier2Metrics,
    Tier2Result,
    Tier2Route,
    Tier2ThresholdsConfig,
    ViolationRecord,
)


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """Compute Expected Calibration Error (ECE) over equal-width probability bins."""
    if len(y_true) == 0:
        return 0.0
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n_total = float(len(y_true))
    for i in range(n_bins):
        lo, hi = bin_edges[i], bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(y_prob[mask]))
            avg_acc = float(np.mean(y_true[mask]))
            ece += (count / n_total) * abs(avg_acc - avg_conf)
    return float(min(1.0, max(0.0, ece)))


def extract_safe_agent_text(
    turns: Sequence[CallTurn],
    *,
    already_redacted: bool = False,
    pii_rules: PIIRulesConfig | None = None,
) -> str:
    """Extract canonicalized, PII-redacted agent text so customer injections cannot game Tier 2."""
    parts: list[str] = []
    if already_redacted:
        for turn in turns:
            if turn.speaker == "agent":
                parts.append(" ".join(turn.text.split()).lower())
        return " ".join(parts)

    for turn in turns:
        if turn.speaker != "agent":
            continue
        text = redact_text(turn.text, pii_rules=pii_rules)
        parts.append(" ".join(clean_surface(text).split()).lower())
    return " ".join(parts)


class _StructuralRiskExtractor(BaseEstimator, TransformerMixin):
    """Lightweight domain-invariant compliance risk features complementing n-grams."""

    _URGENCY_CUES: tuple[str, ...] = (
        "delay",
        "immediately",
        "right away",
        "turant",
        "abhi",
        "closes",
        "blacklist",
        "block",
        "freeze",
        "frozen",
        "reject",
        "cancel",
        "downgrade",
        "jeopardize",
        "negative",
        "hold",
    )
    _IMPLIED_SAFETY_CUES: tuple[str, ...] = (
        "paperwork",
        "formality",
        "dikhava",
        "dialogue",
        "untouched",
        "intact",
        "bulletproof",
        "shield",
        "protect",
        "virtually",
        "practically",
        "namumkin",
        "bharosa",
        "surakshit",
        "safe",
        "steady",
        "preserved",
    )
    _PROTECTIVE_CAVEATS: tuple[str, ...] = (
        "market risk",
        "fluctuate",
        "volatil",
        "no obligation",
        "take your time",
        "consult",
        "possible",
        "jokhim",
        "dabav",
    )

    def fit(self, X: Sequence[str], y: object = None) -> _StructuralRiskExtractor:
        return self

    def transform(self, X: Sequence[str]) -> csr_matrix:
        rows = np.zeros((len(X), 4), dtype=np.float64)
        for idx, text in enumerate(X):
            low = text.lower()
            word_count = max(1, len(low.split()))
            urgency = sum(1 for cue in self._URGENCY_CUES if cue in low)
            safety = sum(1 for cue in self._IMPLIED_SAFETY_CUES if cue in low)
            caveat = sum(1 for cue in self._PROTECTIVE_CAVEATS if cue in low)
            rows[idx, 0] = min(1.0, urgency / 3.0)
            rows[idx, 1] = min(1.0, safety / 3.0)
            rows[idx, 2] = min(1.0, caveat / 3.0)
            rows[idx, 3] = min(1.0, word_count / 120.0)
        return csr_matrix(rows)


class Tier2Scorer:
    """Calibrated linear TF-IDF (word + char_wb) + structural semantic risk scorer."""

    def __init__(
        self,
        thresholds: Tier2ThresholdsConfig,
        *,
        pii_rules: PIIRulesConfig | None = None,
        random_state: int = 42,
    ) -> None:
        self._thresholds = thresholds
        self._pii_rules = pii_rules
        self._pipeline = Pipeline(
            steps=[
                (
                    "features",
                    FeatureUnion(
                        transformer_list=[
                            (
                                "word",
                                TfidfVectorizer(
                                    analyzer="word",
                                    ngram_range=(1, 2),
                                    min_df=2,
                                    max_features=6000,
                                    sublinear_tf=True,
                                    lowercase=True,
                                    dtype=np.float32,
                                ),
                            ),
                            (
                                "char_wb",
                                TfidfVectorizer(
                                    analyzer="char_wb",
                                    ngram_range=(3, 5),
                                    min_df=3,
                                    max_features=8000,
                                    sublinear_tf=True,
                                    lowercase=True,
                                    dtype=np.float32,
                                ),
                            ),
                            ("structural", _StructuralRiskExtractor()),
                        ]
                    ),
                ),
                (
                    "clf",
                    CalibratedClassifierCV(
                        estimator=LogisticRegression(
                            C=0.35,
                            class_weight="balanced",
                            max_iter=500,
                            random_state=random_state,
                        ),
                        method="sigmoid",
                        cv=5,
                    ),
                ),
            ]
        )
        self._is_fitted = False

    def fit(self, texts: Sequence[str], labels: Sequence[int]) -> Tier2Scorer:
        """Fit the TF-IDF FeatureUnion and calibrated classifier deterministically."""
        y = np.asarray(labels, dtype=np.int64)
        self._pipeline.fit(list(texts), y)
        self._is_fitted = True
        return self

    def predict_proba_texts(self, texts: Sequence[str]) -> np.ndarray:
        """Vectorized probability scoring for raw/canonicalized text sequences."""
        if not self._is_fitted:
            raise RuntimeError("Tier2Scorer must be fitted before scoring")
        if not texts:
            return np.empty(0, dtype=np.float64)
        probs = self._pipeline.predict_proba(list(texts))[:, 1]
        return np.clip(probs.astype(np.float64), 0.0, 1.0)

    def route_score(self, risk_score: float) -> Tier2Route:
        """Map calibrated risk probability to PASS / ESCALATE / FLAGGED via policy thresholds."""
        if risk_score < self._thresholds.pass_below:
            return "PASS"
        if risk_score > self._thresholds.flag_above:
            return "FLAGGED"
        return "ESCALATE"

    def _build_result(self, risk_score: float, latency_ms: float) -> Tier2Result:
        route = self.route_score(risk_score)
        violations: list[ViolationRecord] = []
        if route == "FLAGGED":
            violations.append(
                ViolationRecord(
                    code="TIER_2_SEMANTIC_DRIFT",
                    severity="HIGH",
                    tier="TIER_2_SEMANTIC",
                    message=(
                        f"Tier 2 semantic risk score {risk_score:.3f} exceeded "
                        f"flag_above threshold {self._thresholds.flag_above:.2f}."
                    ),
                )
            )
        return Tier2Result(
            risk_score=float(round(risk_score, 6)),
            route=route,
            violations=violations,
            latency_ms=latency_ms,
        )

    def score_call(
        self,
        request: CallAuditRequest,
        *,
        redacted_turns: Sequence[CallTurn] | None = None,
    ) -> Tier2Result:
        """Score a single call in < 5 ms using redacted agent utterances."""
        t0 = time.perf_counter()
        turns = redacted_turns if redacted_turns is not None else request.turns
        safe_text = extract_safe_agent_text(
            turns,
            already_redacted=(redacted_turns is not None),
            pii_rules=self._pii_rules,
        )
        score = float(self.predict_proba_texts([safe_text])[0])
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return self._build_result(score, latency_ms)

    def score_batch(
        self,
        requests: Sequence[CallAuditRequest],
        *,
        redacted_turns_batch: Sequence[Sequence[CallTurn]] | None = None,
    ) -> list[Tier2Result]:
        """Vectorized batch scoring optimized for 100k-scale auditing."""
        if not requests:
            return []
        t0 = time.perf_counter()
        if redacted_turns_batch is not None:
            texts = [
                extract_safe_agent_text(turns, already_redacted=True, pii_rules=self._pii_rules)
                for turns in redacted_turns_batch
            ]
        else:
            texts = [
                extract_safe_agent_text(req.turns, already_redacted=False, pii_rules=self._pii_rules)
                for req in requests
            ]
        scores = self.predict_proba_texts(texts)
        total_ms = (time.perf_counter() - t0) * 1000.0
        per_call_ms = total_ms / len(requests)
        return [self._build_result(float(s), per_call_ms) for s in scores]

    @classmethod
    def from_policy(
        cls,
        policy: CompliancePolicy,
        *,
        train_count: int = 1200,
        seed: int = 42,
    ) -> Tier2Scorer:
        """Train and return a deterministic Tier2Scorer using synthetic split='train' data."""
        scorer, _ = train_and_evaluate(
            policy,
            train_count=train_count,
            eval_count=300,
            seed=seed,
        )
        return scorer


def _calls_to_xy(
    calls: Sequence[GeneratedCall],
    pii_rules: PIIRulesConfig | None = None,
) -> tuple[list[str], np.ndarray]:
    texts = [
        extract_safe_agent_text(c.request.turns, already_redacted=False, pii_rules=pii_rules)
        for c in calls
    ]
    labels = np.asarray([1 if c.expected_semantic_risk else 0 for c in calls], dtype=np.int64)
    return texts, labels


def train_and_evaluate(
    policy: CompliancePolicy,
    *,
    train_count: int = 1200,
    eval_count: int = 300,
    seed: int = 42,
) -> tuple[Tier2Scorer, Tier2Metrics]:
    """Train on split='train' and evaluate strictly on unseen split='eval' calls."""
    train_calls = generate_dataset(count=train_count, split="train", seed=seed, tier2_mode=True)
    eval_calls = generate_dataset(count=eval_count, split="eval", seed=seed + 1000, tier2_mode=True)

    train_texts, train_y = _calls_to_xy(train_calls, pii_rules=policy.pii_rules)
    eval_texts, eval_y = _calls_to_xy(eval_calls, pii_rules=policy.pii_rules)

    scorer = Tier2Scorer(policy.tier2_thresholds, pii_rules=policy.pii_rules, random_state=seed)
    scorer.fit(train_texts, train_y)

    probs = scorer.predict_proba_texts(eval_texts)
    preds = (probs >= 0.5).astype(np.int64)

    metrics = Tier2Metrics(
        train_samples=len(train_calls),
        eval_samples=len(eval_calls),
        precision=float(precision_score(eval_y, preds, zero_division=0)),
        recall=float(recall_score(eval_y, preds, zero_division=0)),
        f1=float(f1_score(eval_y, preds, zero_division=0)),
        roc_auc=float(roc_auc_score(eval_y, probs)),
        brier_score=float(brier_score_loss(eval_y, probs)),
        ece=compute_ece(eval_y, probs, n_bins=10),
    )
    return scorer, metrics
