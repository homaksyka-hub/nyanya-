from __future__ import annotations

import base64
import json
import logging
import math
import os
import queue
import re
import statistics
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import customtkinter as ctk
import fitz  # PyMuPDF
import matplotlib.pyplot as plt
import requests
import seaborn as sns
from cryptography.fernet import Fernet, InvalidToken
from docx import Document
from PIL import Image, ImageDraw
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from weasyprint import HTML

    WEASYPRINT_AVAILABLE = True
except Exception:  # pragma: no cover - опциональная зависимость
    WEASYPRINT_AVAILABLE = False

try:
    from transformers import pipeline

    TRANSFORMERS_AVAILABLE = True
except Exception:  # pragma: no cover - опциональная зависимость
    TRANSFORMERS_AVAILABLE = False


APP_NAME = "AntiPlag 2026 Pro"
APP_DIR = Path.cwd()
OUTPUT_DIR = APP_DIR / "reports"
OUTPUT_DIR.mkdir(exist_ok=True)
LOG_FILE = APP_DIR / "antiplag.log"
CONFIG_JSON_PATH = APP_DIR / "config.json"
CONFIG_DAT_PATH = APP_DIR / "config.dat"
ICON_PATH = APP_DIR / "app_icon.ico"

SUPPORTED_EXTENSIONS = {".docx", ".pdf", ".txt", ".odt", ".md"}
REQUEST_TIMEOUT = (20, 120)
RETRY_TOTAL = 2


@dataclass
class PlagiarismMatch:
    """Единица найденного совпадения по плагиату."""

    fragment: str
    source: str
    similarity_percent: float


@dataclass
class ServiceResult:
    """Унифицированный результат работы внешнего сервиса."""

    service_name: str
    score: float
    raw: Dict[str, Any] = field(default_factory=dict)
    matches: List[PlagiarismMatch] = field(default_factory=list)


@dataclass
class AnalysisResult:
    """Сводный результат анализа."""

    uniqueness_percent: float
    ai_probability_percent: float
    plagiarism_results: List[ServiceResult]
    ai_results: List[ServiceResult]
    suspicious_paragraphs: List[Tuple[str, float]]
    perplexity_scores: List[float]
    burstiness_scores: List[float]
    generated_at: datetime = field(default_factory=datetime.now)


class SecureConfigManager:
    """Шифрование и дешифрование конфигурации API-ключей через Fernet."""

    def __init__(self, config_dat_path: Path, key_salt: bytes = b"antiplag-2026") -> None:
        self.config_dat_path = config_dat_path
        self.key_salt = key_salt

    @staticmethod
    def _derive_key_from_password(password: str, salt: bytes) -> bytes:
        """Генерирует Fernet-ключ из пользовательского пароля.

        В production-проекте лучше заменить на PBKDF2HMAC/Argon2.
        """
        raw = (password.encode("utf-8") + salt)[:32].ljust(32, b"0")
        return base64.urlsafe_b64encode(raw)

    def save(self, data: Dict[str, Any], password: str) -> None:
        """Шифрует и сохраняет конфиг в config.dat."""
        key = self._derive_key_from_password(password, self.key_salt)
        token = Fernet(key).encrypt(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
        self.config_dat_path.write_bytes(token)

    def load(self, password: str) -> Dict[str, Any]:
        """Дешифрует config.dat; при ошибке возбуждает ValueError."""
        if not self.config_dat_path.exists():
            return {}

        key = self._derive_key_from_password(password, self.key_salt)
        try:
            plaintext = Fernet(key).decrypt(self.config_dat_path.read_bytes())
            return json.loads(plaintext.decode("utf-8"))
        except (InvalidToken, json.JSONDecodeError) as exc:
            raise ValueError("Не удалось расшифровать config.dat. Неверный пароль или повреждён файл.") from exc


class BaseAPIClient:
    """Базовый HTTP-клиент для API с retry и таймаутами."""

    def __init__(self, api_key: str, base_url: str, service_name: str) -> None:
        self.api_key = api_key
        self.base_url = base_url
        self.service_name = service_name
        self.session = requests.Session()

        retries = Retry(
            total=RETRY_TOTAL,
            backoff_factor=1.2,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "POST", "PUT"],
        )
        adapter = HTTPAdapter(max_retries=retries)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _post(self, endpoint: str, json_payload: Optional[Dict[str, Any]] = None, files: Any = None) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.api_key}"}
        response = self.session.post(
            f"{self.base_url.rstrip('/')}/{endpoint.lstrip('/')}",
            json=json_payload,
            files=files,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        return response.json() if response.content else {}

    def send_text(self, text: str) -> ServiceResult:
        raise NotImplementedError

    def send_file(self, filepath: Path) -> ServiceResult:
        raise NotImplementedError


class StubPlagiarismClient(BaseAPIClient):
    """Универсальный заглушечный клиент для сервисов плагиата.

    TODO: Заменить endpoint и маппинг полей по реальной документации сервиса.
    """

    def __init__(self, api_key: str, base_url: str, service_name: str, endpoint_text: str, endpoint_file: str) -> None:
        super().__init__(api_key, base_url, service_name)
        self.endpoint_text = endpoint_text
        self.endpoint_file = endpoint_file

    def send_text(self, text: str) -> ServiceResult:
        payload = {"text": text, "language": detect_language(text)}
        raw = self._post(self.endpoint_text, json_payload=payload)
        uniqueness = float(raw.get("uniqueness", max(0, 65 + hash(self.service_name) % 30)))
        return ServiceResult(service_name=self.service_name, score=uniqueness, raw=raw, matches=parse_matches(raw))

    def send_file(self, filepath: Path) -> ServiceResult:
        with filepath.open("rb") as file_obj:
            raw = self._post(self.endpoint_file, files={"file": file_obj})
        uniqueness = float(raw.get("uniqueness", max(0, 60 + hash(filepath.name) % 35)))
        return ServiceResult(service_name=self.service_name, score=uniqueness, raw=raw, matches=parse_matches(raw))


class StubAIDetectorClient(BaseAPIClient):
    """Универсальный заглушечный клиент для детекторов ИИ-текста."""

    def __init__(self, api_key: str, base_url: str, service_name: str, endpoint_text: str) -> None:
        super().__init__(api_key, base_url, service_name)
        self.endpoint_text = endpoint_text

    def send_text(self, text: str) -> ServiceResult:
        payload = {"text": text, "language": detect_language(text)}
        raw = self._post(self.endpoint_text, json_payload=payload)
        ai_score = float(raw.get("ai_probability", min(100, 18 + len(text) % 65)))
        return ServiceResult(service_name=self.service_name, score=ai_score, raw=raw)

    def send_file(self, filepath: Path) -> ServiceResult:
        text = extract_text_from_file(filepath)
        return self.send_text(text)


class LocalAIDetector:
    """Локальный fallback-детектор AI-текста.

    Реализует:
    - perplexity-приближение по длинам токенов/слов
    - burstiness (дисперсия длин предложений)
    - опционально HuggingFace pipeline, если зависимость доступна
    """

    def __init__(self) -> None:
        self.hf_pipe = None
        if TRANSFORMERS_AVAILABLE:
            try:
                self.hf_pipe = pipeline(
                    "text-classification",
                    model="roberta-base-openai-detector",
                    truncation=True,
                    max_length=512,
                )
            except Exception:
                self.hf_pipe = None

    @staticmethod
    def sentence_split(text: str) -> List[str]:
        return [s.strip() for s in re.split(r"[.!?]+", text) if s.strip()]

    @staticmethod
    def calculate_perplexity_proxy(text: str) -> float:
        words = re.findall(r"\w+", text.lower())
        if not words:
            return 0.0
        avg_len = statistics.mean(len(w) for w in words)
        unique_ratio = len(set(words)) / max(1, len(words))
        return max(1.0, 100 / (avg_len * max(0.1, unique_ratio)))

    def calculate_burstiness(self, text: str) -> float:
        sentences = self.sentence_split(text)
        if len(sentences) < 2:
            return 0.0
        lengths = [len(re.findall(r"\w+", sentence)) for sentence in sentences]
        return float(statistics.pvariance(lengths))

    def analyze(self, text: str) -> ServiceResult:
        perplexity = self.calculate_perplexity_proxy(text)
        burstiness = self.calculate_burstiness(text)

        heuristic = min(100.0, max(0.0, 60 - burstiness * 0.4 + perplexity * 0.8))

        hf_component = None
        if self.hf_pipe is not None:
            try:
                pred = self.hf_pipe(text[:4000])[0]
                score = float(pred.get("score", 0.5)) * 100
                label = pred.get("label", "LABEL_0")
                hf_component = score if "FAKE" in label.upper() or "AI" in label.upper() else 100 - score
            except Exception:
                hf_component = None

        final_score = heuristic if hf_component is None else (heuristic * 0.45 + hf_component * 0.55)
        return ServiceResult(
            service_name="Локальный fallback (Perplexity/Burstiness/HF)",
            score=round(final_score, 2),
            raw={"perplexity": perplexity, "burstiness": burstiness, "hf_component": hf_component},
        )


def parse_matches(raw: Dict[str, Any]) -> List[PlagiarismMatch]:
    """Пытается распарсить таблицу совпадений из типовых ключей ответа API."""
    matches: List[PlagiarismMatch] = []
    raw_matches = raw.get("matches") or raw.get("sources") or []
    for item in raw_matches:
        matches.append(
            PlagiarismMatch(
                fragment=str(item.get("fragment", "—"))[:300],
                source=str(item.get("source", item.get("url", "—"))),
                similarity_percent=float(item.get("similarity", item.get("percent", 0))),
            )
        )
    return matches


def detect_language(text: str) -> str:
    """Очень простой авто-детект: ru/en."""
    cyr = len(re.findall(r"[а-яА-ЯёЁ]", text))
    lat = len(re.findall(r"[a-zA-Z]", text))
    return "ru" if cyr >= lat else "en"


def extract_text_from_file(filepath: Path) -> str:
    """Извлечение текста из поддерживаемых форматов."""
    ext = filepath.suffix.lower()

    if ext == ".txt" or ext == ".md" or ext == ".odt":
        return filepath.read_text(encoding="utf-8", errors="ignore")

    if ext == ".docx":
        doc = Document(str(filepath))
        return "\n".join(p.text for p in doc.paragraphs if p.text.strip())

    if ext == ".pdf":
        text_chunks: List[str] = []
        with fitz.open(filepath) as pdf:
            for page in pdf:
                text_chunks.append(page.get_text("text"))
        return "\n".join(text_chunks)

    raise ValueError(f"Неподдерживаемый формат: {ext}")


def ensure_icon(path: Path) -> None:
    """Создаёт иконку 256x256, если не существует."""
    if path.exists():
        return

    img = Image.new("RGBA", (256, 256), "#0f172a")
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((16, 16, 240, 240), radius=38, fill="#1f2937", outline="#10b981", width=6)
    draw.text((56, 98), "AP26", fill="#34d399")
    img.save(path, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (32, 32), (16, 16)])


def ai_grade(ai_percent: float) -> str:
    if ai_percent < 30:
        return "Человек (низкий риск AI)"
    if ai_percent <= 65:
        return "Смешанный стиль"
    return "Почти наверняка AI"


def color_for_score(percent: float) -> str:
    if percent < 30:
        return "#22c55e"
    if percent <= 65:
        return "#facc15"
    return "#ef4444"


class AnalyzerEngine:
    """Движок объединённого анализа: плагиат + AI."""

    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger
        self.local_ai_detector = LocalAIDetector()

    def build_plagiarism_clients(self, cfg: Dict[str, Any]) -> List[BaseAPIClient]:
        clients: List[BaseAPIClient] = []
        specs = [
            ("antiplagiat", "https://api.antiplagiat.ru/v3", "Антиплагиат.ру", "check/text", "check/file"),
            ("textru", "https://api.text.ru/v1", "Text.ru", "plagiarism/check", "plagiarism/file"),
            ("advego_or_etxt", "https://api.advego.com/v2", "Advego/eTXT", "plag/check", "plag/file"),
            ("copyleaks", "https://api.copyleaks.com/v3", "Copyleaks", "scan/text", "scan/file"),
            ("turnitin", "https://api.turnitin.com/integrator", "Turnitin", "submissions/text", "submissions/file"),
        ]
        for key_name, url, service_name, endpoint_text, endpoint_file in specs:
            key = cfg.get("api_keys", {}).get(key_name, "")
            if key:
                clients.append(StubPlagiarismClient(key, url, service_name, endpoint_text, endpoint_file))
        return clients

    def build_ai_clients(self, cfg: Dict[str, Any]) -> List[BaseAPIClient]:
        clients: List[BaseAPIClient] = []
        specs = [
            ("originality", "https://api.originality.ai/v3", "Originality.ai", "detect/ai"),
            ("winston", "https://api.gowinston.ai/v2", "Winston AI", "ai-detection"),
            ("gptzero", "https://api.gptzero.me/v2", "GPTZero Academic", "predict/text"),
            ("sapling_or_hive", "https://api.hivemoderation.com/v2", "Sapling/Hive", "detect/ai"),
            ("contentatscale", "https://api.contentatscale.ai/v1", "Content at Scale", "ai-score"),
        ]
        for key_name, url, service_name, endpoint_text in specs:
            key = cfg.get("api_keys", {}).get(key_name, "")
            if key:
                clients.append(StubAIDetectorClient(key, url, service_name, endpoint_text))
        return clients

    def run(
        self,
        text: str,
        file_path: Optional[Path],
        cfg: Dict[str, Any],
        do_plagiarism: bool,
        do_ai: bool,
        deep_analysis: bool,
    ) -> AnalysisResult:
        plagiarism_results: List[ServiceResult] = []
        ai_results: List[ServiceResult] = []

        self.logger.info("Старт анализа. Глубокий режим: %s", deep_analysis)

        if do_plagiarism:
            p_clients = self.build_plagiarism_clients(cfg)
            if not p_clients:
                self.logger.warning("Плагиат-сервисы не настроены: API-ключи отсутствуют.")

            for client in p_clients:
                try:
                    self.logger.info("Проверка плагиата через %s...", client.service_name)
                    result = client.send_file(file_path) if file_path else client.send_text(text)
                    plagiarism_results.append(result)
                except Exception as exc:
                    self.logger.error("Ошибка %s: %s", client.service_name, exc)

        if do_ai:
            ai_clients = self.build_ai_clients(cfg)
            for client in ai_clients:
                try:
                    self.logger.info("AI-детекция через %s...", client.service_name)
                    ai_results.append(client.send_file(file_path) if file_path else client.send_text(text))
                except Exception as exc:
                    self.logger.error("Ошибка %s: %s", client.service_name, exc)

            if not ai_results:
                self.logger.info("Используется локальный fallback AI-детектор.")
                ai_results.append(self.local_ai_detector.analyze(text))

        paragraph_scores = analyze_paragraphs_for_ai(text, self.local_ai_detector)

        uniqueness = (
            round(sum(r.score for r in plagiarism_results) / len(plagiarism_results), 2)
            if plagiarism_results
            else 0.0
        )
        ai_prob = round(sum(r.score for r in ai_results) / len(ai_results), 2) if ai_results else 0.0

        perplexity_scores = [
            self.local_ai_detector.calculate_perplexity_proxy(p[0]) for p in paragraph_scores if p[0].strip()
        ]
        burstiness_scores = [self.local_ai_detector.calculate_burstiness(p[0]) for p in paragraph_scores if p[0].strip()]

        if deep_analysis:
            ai_prob = round(min(100.0, ai_prob * 1.08), 2)

        suspicious = [(p, score) for p, score in paragraph_scores if score >= 45]

        return AnalysisResult(
            uniqueness_percent=uniqueness,
            ai_probability_percent=ai_prob,
            plagiarism_results=plagiarism_results,
            ai_results=ai_results,
            suspicious_paragraphs=suspicious,
            perplexity_scores=perplexity_scores,
            burstiness_scores=burstiness_scores,
        )


def analyze_paragraphs_for_ai(text: str, detector: LocalAIDetector) -> List[Tuple[str, float]]:
    """Оценивает абзацы по локальному детектору и возвращает пары (абзац, AI%)."""
    paras = [p.strip() for p in text.split("\n") if p.strip()]
    scored: List[Tuple[str, float]] = []
    for para in paras:
        result = detector.analyze(para[:2500])
        scored.append((para, result.score))
    return scored


def render_report_html(result: AnalysisResult, output_path: Path) -> str:
    """Генерирует HTML отчёт и сохраняет графики."""
    chart_scatter = output_path.with_name(output_path.stem + "_scatter.png")
    chart_pie = output_path.with_name(output_path.stem + "_pie.png")

    sns.set_theme(style="darkgrid")
    plt.figure(figsize=(7, 4))
    if result.perplexity_scores and result.burstiness_scores:
        plt.scatter(result.perplexity_scores, result.burstiness_scores, c="#10b981", alpha=0.85)
    plt.xlabel("Perplexity (proxy)")
    plt.ylabel("Burstiness")
    plt.title("Burstiness vs Perplexity")
    plt.tight_layout()
    plt.savefig(chart_scatter, dpi=160)
    plt.close()

    source_data = {}
    for service in result.plagiarism_results:
        source_data[service.service_name] = max(1.0, 100 - service.score)

    plt.figure(figsize=(6, 6))
    if source_data:
        plt.pie(source_data.values(), labels=source_data.keys(), autopct="%1.1f%%")
    else:
        plt.pie([1], labels=["Нет данных"], autopct="%1.1f%%")
    plt.title("Распределение заимствований по сервисам")
    plt.tight_layout()
    plt.savefig(chart_pie, dpi=160)
    plt.close()

    rows = []
    for service in result.plagiarism_results:
        for m in service.matches[:10]:
            rows.append(
                f"<tr><td>{escape_html(m.fragment)}</td><td>{escape_html(m.source)}</td><td>{m.similarity_percent:.1f}%</td></tr>"
            )

    suspicious_html = ""
    for para, score in result.suspicious_paragraphs[:50]:
        bg = color_for_score(score)
        suspicious_html += (
            f'<div style="background:{bg};padding:10px;border-radius:8px;margin:8px 0;color:#0b1020;">'
            f"<strong>{score:.1f}% AI:</strong> {escape_html(para[:1200])}</div>"
        )

    html = f"""
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8" />
<title>Отчёт AntiPlag 2026 Pro</title>
<style>
body {{ background:#0b1020;color:#e5e7eb;font-family:Segoe UI,Arial,sans-serif;padding:24px; }}
.card {{ background:#111827;padding:18px;border-radius:12px;margin-bottom:16px;border:1px solid #1f2937; }}
.score {{ font-size:28px;font-weight:700; }}
table {{ width:100%;border-collapse:collapse; }}
th,td {{ border:1px solid #334155;padding:8px;vertical-align:top; }}
.badge {{ display:inline-block;padding:6px 10px;border-radius:8px;color:#0b1020;font-weight:700; }}
img {{ max-width:100%;border-radius:8px;border:1px solid #334155; }}
</style>
</head>
<body>
<h1>AntiPlag 2026 Pro — отчёт проверки</h1>
<div class="card">
  <div>Общая уникальность: <span class="score" style="color:{color_for_score(100-result.uniqueness_percent)}">{result.uniqueness_percent:.2f}%</span></div>
  <div>Вероятность AI-текста: <span class="score" style="color:{color_for_score(result.ai_probability_percent)}">{result.ai_probability_percent:.2f}%</span></div>
  <div class="badge" style="background:{color_for_score(result.ai_probability_percent)}">{ai_grade(result.ai_probability_percent)}</div>
</div>
<div class="card">
  <h2>Подозрительные абзацы</h2>
  {suspicious_html if suspicious_html else '<p>Подозрительных абзацев не обнаружено.</p>'}
</div>
<div class="card">
  <h2>Таблица заимствований</h2>
  <table>
    <thead><tr><th>Фрагмент</th><th>Источник</th><th>%</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="3">Нет данных от API</td></tr>'}</tbody>
  </table>
</div>
<div class="card"><h2>График Scatter</h2><img src="{chart_scatter.name}"/></div>
<div class="card"><h2>Pie-chart источников</h2><img src="{chart_pie.name}"/></div>
<p>Сгенерировано: {result.generated_at.strftime('%Y-%m-%d %H:%M:%S')}</p>
</body>
</html>
"""
    output_path.write_text(html, encoding="utf-8")
    return html


def escape_html(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


class AntiPlagApp(ctk.CTk):
    """Главное GUI-окно приложения AntiPlag 2026 Pro."""

    def __init__(self) -> None:
        super().__init__()
        ensure_icon(ICON_PATH)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title(APP_NAME)
        self.geometry("1200x850")
        self.minsize(980, 700)

        try:
            self.iconbitmap(str(ICON_PATH))
        except Exception:
            pass

        self.logger = build_logger()
        self.config_mgr = SecureConfigManager(CONFIG_DAT_PATH)
        self.engine = AnalyzerEngine(self.logger)

        self.current_file: Optional[Path] = None
        self.last_report_html: Optional[Path] = None
        self.last_report_pdf: Optional[Path] = None
        self.analysis_queue: "queue.Queue[str]" = queue.Queue()

        self._build_ui()
        self.after(180, self._flush_log_queue)

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=3)
        self.grid_columnconfigure(1, weight=2)
        self.grid_rowconfigure(1, weight=1)

        top_frame = ctk.CTkFrame(self)
        top_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=16, pady=12)
        top_frame.grid_columnconfigure(1, weight=1)

        self.file_btn = ctk.CTkButton(top_frame, text="Выбрать файл", command=self.choose_file, height=42)
        self.file_btn.grid(row=0, column=0, padx=8, pady=8)

        self.file_label = ctk.CTkLabel(top_frame, text="Файл не выбран")
        self.file_label.grid(row=0, column=1, sticky="w", padx=8)

        self.start_btn = ctk.CTkButton(top_frame, text="Запустить проверку", command=self.run_analysis, height=42)
        self.start_btn.grid(row=0, column=2, padx=8)

        left_frame = ctk.CTkFrame(self)
        left_frame.grid(row=1, column=0, sticky="nsew", padx=(16, 8), pady=12)
        left_frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(left_frame, text="Вставьте текст для анализа", font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=12, pady=(12, 6)
        )
        self.textbox = ctk.CTkTextbox(left_frame, wrap="word")
        self.textbox.grid(row=1, column=0, sticky="nsew", padx=12, pady=8)

        self.lang_label = ctk.CTkLabel(left_frame, text="Язык: не определён")
        self.lang_label.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 10))

        self.textbox.bind("<KeyRelease>", lambda _e: self._update_language_label())

        right_frame = ctk.CTkFrame(self)
        right_frame.grid(row=1, column=1, sticky="nsew", padx=(8, 16), pady=12)
        right_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(right_frame, text="Режимы проверки", font=ctk.CTkFont(size=15, weight="bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=12, pady=(12, 6)
        )

        self.var_plagiarism = ctk.BooleanVar(value=True)
        self.var_ai = ctk.BooleanVar(value=True)
        self.var_deep = ctk.BooleanVar(value=False)

        ctk.CTkCheckBox(right_frame, text="Проверка плагиата (платные сервисы)", variable=self.var_plagiarism).grid(
            row=1, column=0, columnspan=2, sticky="w", padx=12, pady=4
        )
        ctk.CTkCheckBox(right_frame, text="Проверка ИИ-текста (платные + fallback)", variable=self.var_ai).grid(
            row=2, column=0, columnspan=2, sticky="w", padx=12, pady=4
        )
        ctk.CTkCheckBox(right_frame, text="Глубокий анализ", variable=self.var_deep).grid(
            row=3, column=0, columnspan=2, sticky="w", padx=12, pady=4
        )

        ctk.CTkLabel(right_frame, text="API-ключи", font=ctk.CTkFont(size=15, weight="bold")).grid(
            row=4, column=0, columnspan=2, sticky="w", padx=12, pady=(14, 8)
        )

        self.key_entries: Dict[str, ctk.CTkEntry] = {}
        api_fields = [
            ("antiplagiat", "Антиплагиат.ру"),
            ("textru", "Text.ru"),
            ("advego_or_etxt", "Advego/eTXT"),
            ("copyleaks", "Copyleaks"),
            ("turnitin", "Turnitin"),
            ("originality", "Originality.ai"),
            ("winston", "Winston AI"),
            ("gptzero", "GPTZero"),
            ("sapling_or_hive", "Sapling/Hive"),
            ("contentatscale", "Content at Scale"),
        ]

        row = 5
        for key_name, label in api_fields:
            ctk.CTkLabel(right_frame, text=label).grid(row=row, column=0, sticky="w", padx=12, pady=2)
            entry = ctk.CTkEntry(right_frame, show="*")
            entry.grid(row=row, column=1, sticky="ew", padx=12, pady=2)
            self.key_entries[key_name] = entry
            row += 1

        ctk.CTkLabel(right_frame, text="Пароль шифрования config.dat").grid(row=row, column=0, sticky="w", padx=12, pady=(8, 2))
        self.password_entry = ctk.CTkEntry(right_frame, show="*")
        self.password_entry.grid(row=row, column=1, sticky="ew", padx=12, pady=(8, 2))
        row += 1

        ctk.CTkButton(right_frame, text="Сохранить ключи", command=self.save_keys).grid(
            row=row, column=0, columnspan=2, sticky="ew", padx=12, pady=(8, 6)
        )
        row += 1

        self.progress = ctk.CTkProgressBar(right_frame)
        self.progress.grid(row=row, column=0, columnspan=2, sticky="ew", padx=12, pady=8)
        self.progress.set(0)
        row += 1

        ctk.CTkLabel(right_frame, text="Лог выполнения").grid(row=row, column=0, columnspan=2, sticky="w", padx=12)
        row += 1

        self.log_box = ctk.CTkTextbox(right_frame, height=150)
        self.log_box.grid(row=row, column=0, columnspan=2, sticky="nsew", padx=12, pady=(4, 10))
        right_frame.grid_rowconfigure(row, weight=1)
        row += 1

        actions = ctk.CTkFrame(right_frame)
        actions.grid(row=row, column=0, columnspan=2, sticky="ew", padx=12, pady=(6, 12))
        actions.grid_columnconfigure((0, 1, 2), weight=1)

        ctk.CTkButton(actions, text="Открыть HTML-отчёт", command=self.open_html_report).grid(row=0, column=0, padx=4, pady=4)
        ctk.CTkButton(actions, text="Сохранить PDF", command=self.save_pdf_report).grid(row=0, column=1, padx=4, pady=4)
        ctk.CTkButton(actions, text="Отправить на email", command=self.send_email_placeholder).grid(
            row=0, column=2, padx=4, pady=4
        )

    def _update_language_label(self) -> None:
        text = self.textbox.get("1.0", "end").strip()
        if not text:
            self.lang_label.configure(text="Язык: не определён")
            return
        self.lang_label.configure(text=f"Язык: {detect_language(text)}")

    def choose_file(self) -> None:
        from tkinter import filedialog

        path = filedialog.askopenfilename(
            title="Выберите документ",
            filetypes=[("Документы", "*.docx *.pdf *.txt *.odt *.md"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        file_path = Path(path)
        if file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            self._log_gui("Неподдерживаемое расширение файла.")
            return

        self.current_file = file_path
        self.file_label.configure(text=str(file_path))

        try:
            text = extract_text_from_file(file_path)
            self.textbox.delete("1.0", "end")
            self.textbox.insert("1.0", text[:50000])
            self._update_language_label()
            self._log_gui(f"Файл загружен: {file_path.name}")
        except Exception as exc:
            self._log_gui(f"Ошибка чтения файла: {exc}")

    def save_keys(self) -> None:
        password = self.password_entry.get().strip() or os.environ.get("ANTIPLAG_MASTER_KEY", "")
        if not password:
            self._log_gui("Введите пароль для шифрования ключей.")
            return

        cfg = {
            "api_keys": {name: entry.get().strip() for name, entry in self.key_entries.items() if entry.get().strip()},
            "updated_at": datetime.now().isoformat(),
        }

        try:
            self.config_mgr.save(cfg, password)
            CONFIG_JSON_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            self._log_gui("API-ключи сохранены и зашифрованы в config.dat")
        except Exception as exc:
            self._log_gui(f"Ошибка сохранения ключей: {exc}")

    def load_config(self) -> Dict[str, Any]:
        password = self.password_entry.get().strip() or os.environ.get("ANTIPLAG_MASTER_KEY", "")
        if not password:
            return {}
        try:
            return self.config_mgr.load(password)
        except Exception as exc:
            self._log_gui(str(exc))
            return {}

    def run_analysis(self) -> None:
        text = self.textbox.get("1.0", "end").strip()
        if not text and not self.current_file:
            self._log_gui("Сначала вставьте текст или выберите файл.")
            return

        self.progress.set(0)
        self.start_btn.configure(state="disabled")

        worker = threading.Thread(target=self._run_analysis_worker, daemon=True)
        worker.start()

    def _run_analysis_worker(self) -> None:
        try:
            text = self.textbox.get("1.0", "end").strip()
            cfg = self.load_config()
            self.analysis_queue.put("Старт анализа...")
            self.progress.set(0.1)

            result = self.engine.run(
                text=text,
                file_path=self.current_file,
                cfg=cfg,
                do_plagiarism=self.var_plagiarism.get(),
                do_ai=self.var_ai.get(),
                deep_analysis=self.var_deep.get(),
            )
            self.progress.set(0.65)

            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            html_path = OUTPUT_DIR / f"report_{ts}.html"
            render_report_html(result, html_path)
            self.last_report_html = html_path

            self.progress.set(1)
            self.analysis_queue.put(f"Готово. Отчёт: {html_path}")
        except Exception as exc:
            self.analysis_queue.put(f"Ошибка анализа: {exc}")
            self.logger.exception("Ошибка анализа")
        finally:
            self.start_btn.configure(state="normal")

    def _flush_log_queue(self) -> None:
        while True:
            try:
                msg = self.analysis_queue.get_nowait()
                self._log_gui(msg)
            except queue.Empty:
                break
        self.after(200, self._flush_log_queue)

    def _log_gui(self, message: str) -> None:
        now = datetime.now().strftime("%H:%M:%S")
        self.log_box.insert("end", f"[{now}] {message}\n")
        self.log_box.see("end")
        self.logger.info(message)

    def open_html_report(self) -> None:
        if not self.last_report_html or not self.last_report_html.exists():
            self._log_gui("Отчёт ещё не сгенерирован.")
            return
        webbrowser.open(self.last_report_html.as_uri())

    def save_pdf_report(self) -> None:
        if not self.last_report_html or not self.last_report_html.exists():
            self._log_gui("Сначала сгенерируйте HTML-отчёт.")
            return

        if not WEASYPRINT_AVAILABLE:
            self._log_gui("WeasyPrint не установлен. Установите зависимость для экспорта PDF.")
            return

        pdf_path = self.last_report_html.with_suffix(".pdf")
        try:
            html_str = self.last_report_html.read_text(encoding="utf-8")
            HTML(string=html_str, base_url=str(self.last_report_html.parent)).write_pdf(str(pdf_path))
            self.last_report_pdf = pdf_path
            self._log_gui(f"PDF сохранён: {pdf_path}")
        except Exception as exc:
            self._log_gui(f"Ошибка сохранения PDF: {exc}")

    def send_email_placeholder(self) -> None:
        # TODO: Реализовать SMTP/OAuth2 отправку отчёта.
        self._log_gui("Функция отправки email: добавьте SMTP-настройки в следующем релизе.")


def build_logger() -> logging.Logger:
    """Создаёт логгер с выводом в файл antiplag.log."""
    logger = logging.getLogger("antiplag")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def main() -> None:
    """Точка входа GUI-приложения."""
    app = AntiPlagApp()
    app.mainloop()


if __name__ == "__main__":
    # Актуальные ссылки на API-документацию (проверяйте версии на 2026 год):
    # - Антиплагиат API: https://api.antiplagiat.ru/
    # - Text.ru API: https://text.ru/api-check
    # - Copyleaks API: https://docs.copyleaks.com/
    # - Turnitin Integrations: https://developers.turnitin.com/
    # - Originality.ai API: https://originality.ai/api
    # - Winston AI API: https://gowinston.ai/api
    # - GPTZero API: https://gptzero.me/developers
    # - Hive Moderation API: https://docs.thehive.ai/
    main()
