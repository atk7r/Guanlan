"""测绘平台合规化(normalizer)层。

每平台一个 normalizer：把该平台原始返回记录归一为统一 Asset（派生层进 metadata，
原始全字段进 raw['sources_raw']）。base 提供 host/port 归一、canonical_key、products
归一、大文本截断、统一组装。纯代码，不调用 LLM。
"""

from osint_ai.normalizers.base import (
    build_normalized_asset,
    canonical_key,
    clean_host,
    normalize_port,
    normalize_products,
    truncate_record,
)

__all__ = [
    "build_normalized_asset",
    "canonical_key",
    "clean_host",
    "normalize_port",
    "normalize_products",
    "truncate_record",
]
