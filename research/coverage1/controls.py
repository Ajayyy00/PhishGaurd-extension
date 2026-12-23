"""Public frozen controls on supplied numerical scores. No assets or feature loading."""
from candidate import need,number
def vote(policy,margins,points,widths,present):
    need(policy in ('A','B','C','D'))
    if type(margins)!=list or len(margins)!=3:return 'unavailable','missing'
    if policy=='A':
        if not number(margins[2]):return 'unavailable','missing'
        return ('phishing' if margins[2]>=points['tree'] else 'no_alert'),'classified'
    if present is not True:return 'unavailable','missing'
    votes=[int(s>=points[k]) for k,s in zip(('C1','F-tree','tree'),margins) if number(s)]
    if policy=='B':
        if len(votes)!=3:return 'unavailable','missing'
        if len(set(votes))!=1:return 'uncertain','disagreement'
        side=votes[0]
    else:
        if len(votes)<2:return 'unavailable','no_majority'
        if max(votes.count(0),votes.count(1))<2:return 'unavailable','no_majority'
        side=int(sum(votes)>=2)
    if policy!='C':
        if not number(margins[2]):return 'unavailable','missing'
        if (2*side-1)*(margins[2]-points['tree'])<widths[side]*(.25 if policy=='D' else 1):
            return 'uncertain','margin'
    return ('phishing' if side else 'no_alert'),'classified'
