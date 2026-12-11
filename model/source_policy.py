"""Eligibility checks on observations supplied by off-chain sources."""


def payment_decision(expected,observation,now,max_age=60):
    fields=('payment_ref','amount_minor','currency','beneficiary_account','settlement_profile')
    if any(observation.get(k)!=expected[k] for k in fields):return False,'subject-mismatch'
    if observation.get('status')!='credited':return False,'not-beneficiary-credit'
    if observation.get('final_under_profile') is not True:return False,'finality-unconfirmed'
    stamp=observation.get('observed_at')
    if not isinstance(stamp,int) or not 0<=now-stamp<=max_age:return False,'stale-or-future-observation'
    return True,'eligible-to-sign'


def document_decision(expected,observation,now,max_age=60):
    if observation.get('document_digest')!=expected['document_digest']:return False,'wrong-document'
    if observation.get('operative_reference')!=expected['operative_reference']:return False,'wrong-reference'
    if observation.get('issuer_signature_valid') is not True:return False,'invalid-issuer-signature'
    if observation.get('presented') is not True or observation.get('revoked') is not False:return False,'presentation-or-revocation'
    if not 0<=now-observation.get('observed_at',-10**9)<=max_age:return False,'stale-or-future-observation'
    return True,'eligible-to-sign'


def pay_policy(s):return 'S' in s and bool({'V1','V2'}&s)


def doc_policy(s):return {'I','D'}<=s
