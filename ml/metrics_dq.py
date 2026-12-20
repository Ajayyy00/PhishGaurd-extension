"""Frozen decisions and descriptive ranking on disjoint roles. No implicit alerts."""
from functools import lru_cache

import numpy as np
from scipy.special import betaincinv


DRAWS = 2000
SEED = 20261213


def _labels(y):
    y = np.asarray(y)
    if y.ndim != 1 or not np.isin(y, (0, 1)).all():
        raise ValueError('one binary label per group required')
    return y.astype(np.int8, copy=False)


def _values(v, y, binary=False):
    v = np.asarray(v, dtype=np.float64)
    if v.shape != y.shape:
        raise ValueError('unaligned observations')
    if binary and (np.isinf(v).any() or not np.isin(v[np.isfinite(v)], (0, 1)).all()):
        raise ValueError('decisions must be 0, 1 or NaN')
    return v


def _rate(k, n):
    return float(k / n) if n else None


@lru_cache(maxsize=8192)
def _cp(k, n, alpha=.05):
    """Two-sided exact binomial limits. At alpha=.05 each endpoint is one-sided 97.5%."""
    if n == 0:
        return None
    lo = float(betaincinv(k, n-k+1, alpha / 2)) if k else 0.
    hi = float(betaincinv(k+1, n-k, 1-alpha / 2)) if k < n else 1.
    return lo, hi


def threshold(benign_scores, limit=.01):
    """O-only. Exclude the whole boundary tie under a float64 >= decision.

    The CP budget is a selection rule. Its upper endpoint on O is not a
    guarantee on new data or a correction for correlated benign groups.
    """
    values = np.asarray(benign_scores, dtype=np.float64)
    if values.ndim != 1 or not 0 < limit < 1:
        raise ValueError('expected a score vector and 0 < FPR limit < 1')
    values = values[np.isfinite(values)]
    n = len(values)
    k, hi = -1, n
    while k + 1 < hi:
        mid = (k + hi) // 2
        if _cp(mid, n)[1] <= limit:
            k = mid
        else:
            hi = mid
    if k < 0:
        return None
    j = n - 1 - k
    with np.errstate(over='ignore'):
        cut = np.nextafter(np.partition(values, j)[j], np.inf)
    return float(cut) if np.isfinite(cut) else None


def rank(y, s):
    """Retrospective ceilings on finite scores, including the no-alert point.

    ROC and PR use trapezoidal integration. AP uses the stepwise definition.
    No splitting ties. A ceiling needs room for at least one false positive.
    """
    y = _labels(y)
    s = _values(s, y)
    valid = np.isfinite(s)
    y, s = y[valid], s[valid]
    b, p = map(int, np.bincount(y, minlength=2))
    out = dict(benign=b, phishing=p, missing=int((~valid).sum()),
               roc=None, pr=None, ap=None, r1=None, r05=None, r01=None)
    if not b or not p:
        return out
    order = np.argsort(-s, kind='stable')
    scores = s[order]
    ends = np.r_[np.flatnonzero(scores[:-1] != scores[1:]), len(s)-1]
    tp = np.cumsum(y[order], dtype=np.int64)[ends]
    fp = ends + 1 - tp
    recall = tp / p
    precision = tp / (tp + fp)
    drecall = np.diff(recall, prepend=0.)
    out['ap'] = float(np.dot(drecall, precision))
    out['pr'] = float(np.dot(drecall, (np.r_[1., precision[:-1]] + precision) / 2))
    out['roc'] = float(np.dot(np.diff(fp, prepend=0) / b, (np.r_[0., recall[:-1]] + recall) / 2))
    for key, den in [('r1', 100), ('r05', 200), ('r01', 1000)]:
        if b >= den:
            out[key] = float(recall[fp <= b // den].max(initial=0.))
    return out


def summarize(y, s, a):
    """Decision rates use known decisions. Missing counts follow [benign, phishing].

    Binomial intervals assume independent representatives. F1 is the monotonic
    transform 2J/(1+J) of J=TP/(TP+FP+FN) conditional on this union.
    Ranking support can differ from alert support. Binary policies pass s=None.
    """
    y = _labels(y)
    a = _values(a, y, binary=True)
    valid = np.isfinite(a)
    b0, p0 = map(int, np.bincount(y, minlength=2))
    b, p = map(int, np.bincount(y[valid], minlength=2))
    fp, tp = map(int, np.bincount(y[a == 1], minlength=2))
    tn, fn = b-fp, p-tp
    rates = dict(recall=(tp, p), fpr=(fp, b), accuracy=(tp+tn, p+b),
                 precision=(tp, tp+fp), coverage=(p+b, p0+b0))
    ci = {k: _cp(*v) for k, v in rates.items()}
    j = _cp(tp, tp+fp+fn)
    ci['f1'] = [2*x/(1+x) for x in j] if j else None
    return dict(n=p0+b0, counts=[b0, p0], tp=tp, fp=fp, tn=tn, fn=fn,
                missing=[b0-b, p0-p], coverage_by_class=[_rate(b, b0), _rate(p, p0)],
                recall_bounds=[_rate(tp, p0), _rate(tp+p0-p, p0)],
                fpr_bounds=[_rate(fp, b0), _rate(fp+b0-b, b0)],
                f1=_rate(2*tp, 2*tp+fp+fn), ci95=ci,
                rank=rank(y, s) if s is not None else None,
                **{k: _rate(*v) for k, v in rates.items()})


def _changes(a, b, templates):
    change = a.astype(np.int8) - b.astype(np.int8)
    n = len(a)
    plus = int((change == 1).sum())
    minus = int((change == -1).sum())
    out = dict(n=n, plus=plus, minus=minus, net=plus-minus, delta=_rate(plus-minus, n),
               exact_conservative=None, templates=None, largest_share=None, cluster_ci=None)
    if not n:
        return out
    # Bonferroni union bound over two discordance rates, each with a 97.5% CI.
    inc, dec = _cp(plus, n, .025), _cp(minus, n, .025)
    out['exact_conservative'] = [inc[0]-dec[1], inc[1]-dec[0]]
    if templates.dtype.kind in 'fc' and not np.isfinite(templates).all():
        return out
    if templates.dtype.kind == 'O' and any(x is None or x != x for x in templates):
        return out
    _, ids, sizes = np.unique(templates, return_inverse=True, return_counts=True)
    out.update(templates=len(sizes), largest_share=float(sizes.max()/n))
    if len(sizes) < 20:
        return out
    # A whole-template bootstrap depends only on (size, net flags) per template.
    # Compress identical pairs to avoid a draws x representatives allocation.
    net = np.bincount(ids.ravel(), weights=change).astype(np.int64)
    cells, freq = np.unique(np.column_stack((sizes, net)), axis=0, return_counts=True)
    rng = np.random.default_rng(SEED)
    estimates = np.empty(DRAWS)
    for start in range(0, DRAWS, 64):
        stop = min(start + 64, DRAWS)
        multiplicity = rng.multinomial(len(sizes), freq/len(sizes), size=stop-start)
        totals = multiplicity @ cells
        estimates[start:stop] = totals[:, 1] / totals[:, 0]
    lo, hi = np.quantile(estimates, [.025, .975])
    if lo < hi:
        out['cluster_ci'] = [float(lo), float(hi)]
    return out


def paired(y, a, b, clusters):
    """A minus B on common support. Positive FPR change means more false alarms."""
    y = _labels(y)
    a, b = _values(a, y, True), _values(b, y, True)
    clusters = np.asarray(clusters)
    if clusters.shape != y.shape:
        raise ValueError('unaligned templates')
    common = np.isfinite(a) & np.isfinite(b)
    out = {}
    for i, key in enumerate(('fpr', 'recall')):
        mask = common & (y == i)
        out[key] = _changes(a[mask], b[mask], clusters[mask])
        out[key]['excluded'] = int((~common & (y == i)).sum())
    return out
