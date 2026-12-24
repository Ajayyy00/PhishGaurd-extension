"""Compact V5 URL evidence using the unchanged CPU encoder and page reducer."""
from urllib.parse import urlsplit, urlunsplit

VIEW_NAMES=['v6_https','v6_https_host','v6_path_delta','v6_scheme_delta']

def views(encoder, url, original):
    parsed=urlsplit(url)
    canonical=urlunsplit(('https',parsed.netloc,parsed.path or '/', '', ''))
    host=urlunsplit(('https',parsed.netloc,'/', '', ''))
    secure=original if canonical==url else encoder.probability(canonical)
    host_score=secure if host==canonical else encoder.probability(host)
    return [secure,host_score,secure-host_score,secure-original]
