"""Imagens sinteticas de um cartao, so para testes. NAO substituem fotografias reais de BIs."""
import cv2
import numpy as np

LINES = ["REPUBLICA DE ANGOLA", "BILHETE DE IDENTIDADE", "NOME: UTILIZADOR TESTE UM", "N: 000000001LA001",
         "DATA DE NASCIMENTO: 01/01/1990", "NATURALIDADE: LUANDA", "FILHO DE PAI TESTE UM E DE MAE TESTE UM",
         "EMITIDO EM: 01/03/2022", "VALIDO ATE: 01/03/2032"]


def card(size=(1600, 1100), margin=(160, 150), lines=LINES, bg=60, paper=(225, 225, 215), seed=0):
    rng = np.random.default_rng(seed)
    w, h = size
    img = np.full((h, w, 3), bg, np.uint8)
    img = np.clip(img + rng.normal(0, 3, img.shape), 0, 255).astype(np.uint8)
    x0, y0, x1, y1 = margin[0], margin[1], w - margin[0], h - margin[1]
    cv2.rectangle(img, (x0, y0), (x1, y1), paper, -1)
    for i, t in enumerate(lines):
        cv2.putText(img, t, (x0 + 40, y0 + 80 + i * 78), cv2.FONT_HERSHEY_SIMPLEX, 1.25, (20, 20, 20), 2, cv2.LINE_AA)
    return img


def png(img) -> bytes:
    return cv2.imencode(".png", img)[1].tobytes()


def jpg(img) -> bytes:
    return cv2.imencode(".jpg", img)[1].tobytes()
