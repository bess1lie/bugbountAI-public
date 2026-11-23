from __future__ import annotations

import logging
import math
from collections import defaultdict
from typing import Any

logger = logging.getLogger(__name__)


class KnowledgeIndex:
    def __init__(self):
        self._inverted_index: dict[str, set[str]] = defaultdict(set)
        self._forward_index: dict[str, dict[str, Any]] = {}
        self._term_frequencies: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._document_count: int = 0

    def add_document(self, doc_id: str, content: dict[str, Any]) -> None:
        if doc_id in self._forward_index:
            self.remove_document(doc_id)

        self._forward_index[doc_id] = content
        self._document_count += 1

        text_content = self._extract_text(content)
        terms = self._tokenize(text_content)

        for term in terms:
            self._inverted_index[term].add(doc_id)
            self._term_frequencies[doc_id][term] += 1

    def remove_document(self, doc_id: str) -> None:
        if doc_id not in self._forward_index:
            return

        content = self._forward_index[doc_id]
        text_content = self._extract_text(content)
        terms = self._tokenize(text_content)

        for term in terms:
            if term in self._inverted_index:
                self._inverted_index[term].discard(doc_id)
                if not self._inverted_index[term]:
                    del self._inverted_index[term]

        if doc_id in self._term_frequencies:
            del self._term_frequencies[doc_id]

        del self._forward_index[doc_id]
        self._document_count -= 1

    def search(self, query: str, top_k: int = 10) -> list[tuple[str, float]]:
        terms = self._tokenize(query)
        if not terms:
            return []

        scores: dict[str, float] = defaultdict(float)

        for term in terms:
            if term not in self._inverted_index:
                continue

            doc_ids = self._inverted_index[term]
            idf = self._compute_idf(len(doc_ids))

            for doc_id in doc_ids:
                tf = self._term_frequencies[doc_id].get(term, 0)
                tf_normalized = tf / max(len(self._tokenize(self._extract_text(self._forward_index.get(doc_id, {})))), 1)
                scores[doc_id] += tf_normalized * idf

        sorted_results = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        return sorted_results[:top_k]

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        return self._forward_index.get(doc_id)

    def get_all_documents(self) -> dict[str, dict[str, Any]]:
        return dict(self._forward_index)

    def get_statistics(self) -> dict[str, Any]:
        return {
            "document_count": self._document_count,
            "unique_terms": len(self._inverted_index),
            "avg_terms_per_doc": (
                sum(len(self._term_frequencies[doc_id]) for doc_id in self._forward_index) / max(self._document_count, 1)
            ),
        }

    def clear(self) -> None:
        self._inverted_index.clear()
        self._forward_index.clear()
        self._term_frequencies.clear()
        self._document_count = 0

    _META_KEYS = frozenset({
        "finding_id", "created_at", "updated_at", "status",
        "severity", "is_duplicate", "is_false_positive",
        "remediation", "cwe_ids", "owasp_ids", "cve_ids", "metadata",
    })

    def _extract_text(self, content: dict[str, Any]) -> str:
        texts = []
        for key, value in content.items():
            if key in self._META_KEYS:
                continue
            if isinstance(value, str):
                texts.append(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        texts.append(item)
        return " ".join(texts)

    def _tokenize(self, text: str) -> list[str]:
        text = text.lower()
        tokens = []
        current_token = []

        for char in text:
            if char.isalnum() or char == "_":
                current_token.append(char)
            else:
                if current_token:
                    token = "".join(current_token)
                    if len(token) > 1:
                        tokens.append(token)
                    current_token = []

        if current_token:
            token = "".join(current_token)
            if len(token) > 1:
                tokens.append(token)

        return tokens

    def _compute_idf(self, doc_frequency: int) -> float:
        if doc_frequency == 0:
            return 0.0
        return math.log((self._document_count + 1) / (doc_frequency + 1)) + 1


class SimilarityEngine:
    def __init__(self, threshold: float = 0.7):
        self._threshold = threshold
        self._index = KnowledgeIndex()

    def add_item(self, item_id: str, content: dict[str, Any]) -> None:
        self._index.add_document(item_id, content)

    def remove_item(self, item_id: str) -> None:
        self._index.remove_document(item_id)

    def find_similar(self, query_content: dict[str, Any], top_k: int = 5) -> list[tuple[str, float]]:
        query_text = self._extract_text(query_content)
        results = self._index.search(query_text, top_k=top_k)

        filtered_results = [(doc_id, score) for doc_id, score in results if score >= self._threshold]
        return filtered_results

    def is_duplicate(self, query_content: dict[str, Any]) -> bool:
        similar = self.find_similar(query_content, top_k=1)
        return len(similar) > 0

    def set_threshold(self, threshold: float) -> None:
        self._threshold = max(0.0, min(1.0, threshold))

    def get_statistics(self) -> dict[str, Any]:
        stats = self._index.get_statistics()
        stats["similarity_threshold"] = self._threshold
        return stats

    def clear(self) -> None:
        self._index.clear()

    def _extract_text(self, content: dict[str, Any]) -> str:
        return self._index._extract_text(content)
