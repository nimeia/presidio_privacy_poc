from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from typing import Dict, List, Optional

import spacy
from presidio_analyzer import (
    AnalyzerEngine,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine


def _b64url_decode(s: str) -> bytes:
    padding = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + padding)


def is_valid_jwt(token: str) -> bool:
    '''
    Basic JWT sanity check:
    - 3 dot-separated parts
    - header/payload are base64url JSON objects

    NOTE: This does NOT verify signature.
    '''
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return False
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        return isinstance(header, dict) and isinstance(payload, dict)
    except Exception:
        return False


def is_valid_cn_id18(idno: str) -> bool:
    '''
    Mainland China 18-digit ID:
    - regex format
    - birthday valid
    - checksum valid
    '''
    if not re.fullmatch(r"[1-9]\d{16}[\dXx]", idno):
        return False

    birth = idno[6:14]  # YYYYMMDD
    try:
        datetime.strptime(birth, "%Y%m%d")
    except ValueError:
        return False

    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    mapping = "10X98765432"
    s = 0
    for i in range(17):
        s += int(idno[i]) * weights[i]
    check = mapping[s % 11]
    return check.upper() == idno[-1].upper()


class BlankSpacyNlpEngine(NlpEngine):
    '''
    A minimal spaCy-backed NlpEngine that uses `spacy.blank(lang)`.

    Why:
    - Keeps Presidio API happy (it expects an NlpEngine + NlpArtifacts)
    - Works offline (no need to download en_core_web_sm)
    - For regex/pattern recognizers (phone/email/card/jwt/conn-string/cn-id),
      this is sufficient.
    '''

    def __init__(self):
        self._models: Dict[str, "spacy.language.Language"] = {}

    def _get_model(self, language: str):
        language = (language or "en").lower()
        if language not in self._models:
            self._models[language] = spacy.blank(language)
        return self._models[language]

    def load(self) -> None:
        return

    def is_loaded(self) -> bool:
        return True

    def get_supported_languages(self) -> List[str]:
        return ["en", "zh"]

    def get_supported_entities(self) -> List[str]:
        return []

    def is_stopword(self, word: str, language: str) -> bool:
        nlp = self._get_model(language)
        return word.lower() in nlp.Defaults.stop_words

    def is_punct(self, word: str, language: str) -> bool:
        return bool(re.fullmatch(r"\W+", word))

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        nlp = self._get_model(language)
        doc = nlp(text)
        tokens_indices = [t.idx for t in doc]
        lemmas = [t.lemma_ if t.lemma_ else t.text for t in doc]
        return NlpArtifacts(
            entities=[],
            tokens=doc,
            tokens_indices=tokens_indices,
            lemmas=lemmas,
            nlp_engine=self,
            language=language,
            scores=None,
        )

    def process_batch(self, texts: List[str], language: str) -> List[NlpArtifacts]:
        return [self.process_text(t, language) for t in texts]


class ChinaIdCardRecognizer(EntityRecognizer):
    '''CN 18-digit ID card recognizer with checksum validation.'''

    def __init__(self, supported_entity: str = "CN_ID_CARD"):
        super().__init__(supported_entities=[supported_entity], name="China ID Card Recognizer")
        self._regex = re.compile(
            r"(?<!\d)([1-9]\d{5}(?:18|19|20)\d{2}"
            r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
        )

    def load(self) -> None:
        return

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Optional[NlpArtifacts] = None,
    ) -> List[RecognizerResult]:
        if self.supported_entities[0] not in entities:
            return []
        results: List[RecognizerResult] = []
        for m in self._regex.finditer(text):
            val = m.group(1)
            if is_valid_cn_id18(val):
                results.append(
                    RecognizerResult(
                        entity_type=self.supported_entities[0],
                        start=m.start(1),
                        end=m.end(1),
                        score=0.95,
                    )
                )
        return results


class JwtRecognizer(EntityRecognizer):
    '''Detect JWT and validate decodable header/payload.'''

    def __init__(self, supported_entity: str = "JWT"):
        super().__init__(supported_entities=[supported_entity], name="JWT Recognizer")
        self._regex = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

    def load(self) -> None:
        return

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Optional[NlpArtifacts] = None,
    ) -> List[RecognizerResult]:
        if self.supported_entities[0] not in entities:
            return []
        results: List[RecognizerResult] = []
        for m in self._regex.finditer(text):
            token = m.group(0)
            if is_valid_jwt(token):
                results.append(
                    RecognizerResult(
                        entity_type=self.supported_entities[0],
                        start=m.start(0),
                        end=m.end(0),
                        score=0.9,
                    )
                )
        return results


class ConnectionStringRecognizer(EntityRecognizer):
    '''
    Detect common connection strings:
    - URI style: postgresql://user:pass@host/db, mongodb://..., redis://...
    - JDBC: jdbc:postgresql://...
    - Key/value with password: Host=...;User=...;Password=...
    - Config line style: spring.datasource.password=...
    '''

    def __init__(self, supported_entity: str = "CONNECTION_STRING"):
        super().__init__(supported_entities=[supported_entity], name="Connection String Recognizer")

        self._uri_regex = re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|kafka|mssql|sqlserver)"
            r"://[^\s'\"<>]+"
        )
        self._jdbc_regex = re.compile(r"(?i)\bjdbc:[a-z0-9]+://[^\s'\"<>]+")
        self._kv_regex = re.compile(
            r"(?i)\b(?:Server|Data Source|Host|Address)\s*=\s*[^;]+;\s*"
            r"(?:User(?:\s*Id)?|UID)\s*=\s*[^;]+;\s*"
            r"(?:Password|PWD)\s*=\s*[^;]+;?"
        )
        self._config_regex = re.compile(
            r"(?i)\b(?:spring\.datasource\.(?:url|username|password)|"
            r"datasource\.(?:url|username|password)|"
            r"(?:db|database)_(?:url|user|username|password)|"
            r"(?:password|passwd|pwd))\s*[:=]\s*[^\s]+"
        )

    def load(self) -> None:
        return

    def _emit(self, m: re.Match, score: float) -> RecognizerResult:
        return RecognizerResult(
            entity_type=self.supported_entities[0],
            start=m.start(0),
            end=m.end(0),
            score=score,
        )

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Optional[NlpArtifacts] = None,
    ) -> List[RecognizerResult]:
        if self.supported_entities[0] not in entities:
            return []
        results: List[RecognizerResult] = []

        for m in self._uri_regex.finditer(text):
            s = m.group(0)
            if re.search(r"://[^/\s]+:[^@\s]+@", s) or re.search(r"(?i)(password|passwd|pwd)=", s):
                results.append(self._emit(m, 0.9))
            else:
                results.append(self._emit(m, 0.75))

        for m in self._jdbc_regex.finditer(text):
            results.append(self._emit(m, 0.85))

        for m in self._kv_regex.finditer(text):
            results.append(self._emit(m, 0.9))

        for m in self._config_regex.finditer(text):
            results.append(self._emit(m, 0.7))

        return results


def build_analyzer() -> AnalyzerEngine:
    '''
    Build Presidio AnalyzerEngine with:
    - Predefined recognizers
    - CN mobile phone regex recognizer
    - Custom CN ID/JWT/Connection String recognizers
    - A lightweight offline NLP engine (spaCy blank model)
    '''
    nlp_engine = BlankSpacyNlpEngine()

    registry = RecognizerRegistry()
    registry.load_predefined_recognizers()

    cn_phone_pattern = Pattern(
        name="cn_mobile_phone",
        regex=r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)",
        score=0.65,
    )
    cn_phone_recognizer = PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        patterns=[cn_phone_pattern],
        context=["手机", "手机号", "电话", "tel", "mobile", "phone"],
    )
    registry.add_recognizer(cn_phone_recognizer)

    registry.add_recognizer(ChinaIdCardRecognizer())
    registry.add_recognizer(JwtRecognizer())
    registry.add_recognizer(ConnectionStringRecognizer())

    return AnalyzerEngine(registry=registry, nlp_engine=nlp_engine)
