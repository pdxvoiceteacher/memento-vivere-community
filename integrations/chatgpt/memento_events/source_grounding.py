"""Source prompt construction and quote checks, never authority or adherence proof."""
import json

from triadicbrain.assurance.canonical import canonical_bytes, sha256_bytes
from .source_documents import SourceError

MAX_CONTEXT = 32768
CONTEXT_RESERVE = 3072  # 2048 template/control tokens plus 1024 output tokens.
MANIFEST_FIELDS = ('id', 'source_kind', 'reference', 'sha256', 'raw_sha256', 'media_type', 'bytes')


def manifest(documents):
    return [{**{key: item[key] for key in MANIFEST_FIELDS}, 'parser': item.get('parser', 'memento-source-v1'),
             **({'pages': item['pages']} if 'pages' in item else {})}
            for item in documents]


def check_budget(messages, context_tokens):
    # A conservative byte budget, not a tokenizer or proof of backend attention.
    # Never silently crop a document, guidance, references or the prompt.
    if (type(context_tokens) is not int or not 4096 <= context_tokens <= MAX_CONTEXT
            or sum(len(m['content'].encode('utf-8')) for m in messages) + CONTEXT_RESERVE > context_tokens):
        raise SourceError('SOURCE_CONTEXT_TOO_LARGE')


def citations(response, documents):
    """Validate source IDs and exact quoted substrings; do not grade reasoning."""
    raw = response.strip()
    if raw.startswith('```json\n') and raw.endswith('\n```'):
        raw = raw[8:-4]
    try:
        value = json.loads(raw)
        rows = value.get('sources') if type(value) is dict else None
        if type(rows) is not list or not 1 <= len(rows) <= 16:
            return []
        by_id = {d['id']: d for d in documents}
        result = []
        for row in rows:
            if (type(row) is not dict or set(row) != {'id', 'quote'}
                    or type(row['id']) is not str or type(row['quote']) is not str
                    or not row['quote'].strip() or not 8 <= len(row['quote'].encode('utf-8')) <= 1000):
                return []
            source = by_id.get(row['id'])
            result.append({'source_id': row['id'], 'quote': row['quote'],
                           'quote_matches': bool(source and row['quote'] in source['text'])})
        return result
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return []


def bundle_evidence(documents, messages):
    sources = manifest(documents)
    return {'sources': sources, 'bundle_sha256': sha256_bytes(canonical_bytes(sources)),
            'prompt_sha256': sha256_bytes(canonical_bytes(messages))}
