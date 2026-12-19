"""Prova de vida ACTIVA por desafio-resposta, 100% local.

O servidor sorteia uma sequencia de movimentos da cabeca (ex.: direita, esquerda, centro) valida por pouco
tempo e uma so vez. O cliente envia fotogramas em ordem; o servidor verifica a sequencia de rotacao, que o
rosto e o mesmo da selfie, e que os fotogramas nao sao repetidos.

LIMITES (leia antes de confiar): isto trava fotografias estaticas, ecras parados e repeticoes de uma gravacao
antiga (o desafio e aleatorio e de uso unico). NAO trava, por si so, um video gerado/deepfake em tempo real,
nem injeccao por camara virtual ou dispositivo comprometido. Mitigacao: revisao humana por amostragem e
atestacao do dispositivo no SDK. Limiares NAO calibrados."""
import hashlib
import secrets
import statistics
from datetime import timedelta

import numpy as np

from ..models import utcnow
from ..providers.base import FaceNotFound, LivenessResult
from ..quality import decode

MAX_FRAMES = 40


def new_challenge(ttl_seconds: int = 120) -> dict:
    order = ["left", "right"]
    secrets.SystemRandom().shuffle(order)
    return {"id": "chl_" + secrets.token_hex(8), "steps": [*order, "center"],
            "expires_at": (utcnow() + timedelta(seconds=ttl_seconds)).isoformat(), "used": False}


def steps_satisfied(yaws: list, steps: list, turn_min: float, center_max: float) -> int:
    """Quantos passos do desafio foram cumpridos, em ordem, ao longo da sequencia de fotogramas."""
    idx, done = 0, 0
    for step in steps:
        found = False
        while idx < len(yaws):
            y, idx = yaws[idx], idx + 1
            if y is None:
                continue
            if (step == "left" and y <= -turn_min) or (step == "right" and y >= turn_min) or \
                    (step == "center" and abs(y) <= center_max):
                found = True
                break
        if not found:
            break
        done += 1
    return done


class ChallengeLiveness:
    def __init__(self, engine, turn_min=0.22, center_max=0.15, min_frames=6, min_tracked=0.6,
                 identity_median_max=0.65, identity_sample=5):
        self.engine = engine
        self.turn_min, self.center_max, self.min_frames, self.min_tracked = turn_min, center_max, min_frames, min_tracked
        self.identity_median_max, self.identity_sample = identity_median_max, identity_sample

    def check(self, selfie: bytes, frames: list, challenge: dict | None) -> LivenessResult:
        if not challenge:
            return LivenessResult(False, 0.0, ["no_challenge"])
        if len(frames) < self.min_frames:
            return LivenessResult(False, 0.0, ["too_few_frames"])
        frames = frames[:MAX_FRAMES]
        signals: list[str] = []

        if len({hashlib.sha256(f).hexdigest() for f in frames}) / len(frames) < 0.7:
            signals.append("duplicate_frames")

        images = [decode(f) for f in frames]
        obs = []
        for img in images:
            try:
                obs.append(self.engine.observe(img, embed=False))
            except FaceNotFound:
                obs.append(None)
        tracked = [i for i, o in enumerate(obs) if o]
        if len(tracked) < self.min_tracked * len(frames):
            signals.append("face_not_tracked")

        steps = challenge["steps"]
        done = steps_satisfied([o.yaw if o else None for o in obs], steps, self.turn_min, self.center_max)
        if done < len(steps):
            signals.append("challenge_not_completed")

        # o rosto dos fotogramas tem de ser o da selfie (liga a prova de vida a quem foi comparado com o BI)
        if tracked:
            try:
                ref = self.engine.observe(decode(selfie)).embedding
                pick = [tracked[int(i)] for i in np.linspace(0, len(tracked) - 1, min(self.identity_sample, len(tracked)))]
                dists = [float(np.linalg.norm(ref - self.engine.observe(images[i]).embedding)) for i in pick]
                if statistics.median(dists) > self.identity_median_max:
                    signals.append("face_changed")
            except FaceNotFound:
                signals.append("selfie_face_missing")

        if signals:
            return LivenessResult(False, round(0.5 * done / len(steps), 2), signals)
        return LivenessResult(True, 0.95, [])
