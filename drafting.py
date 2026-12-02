"""Low-risk drafting only. No tools, messages, decisions or untrusted source text.

One draft is generated per policy step, from facts established by steps that already ran. There is no bundle:
every model request asks for exactly one message of one kind."""
import json
import os
import threading
import urllib.request
from claims import redact, parse_model_json, NO_THINKING

KINDS=['teams','iam','soc','close_notes']
MODE_AI='AI drafts — review required'
MODE_OFFLINE='Template drafts — LLM not connected'
MODE_FAILED='Template drafts — LLM request failed'
MODE_DISABLED='Template drafts — offline mode'

_LOCAL=threading.local()

def requests_made():
    """How many model requests THIS thread has sent from draft_one so far. The count is taken where the request leaves, so a caller can
    measure what a draft really cost (a wrapper that calls draft_one twice shows up as two) instead of trusting what the draft reports."""
    return getattr(_LOCAL,'count',0)

def templates(context):
    ticket=context['ticket'];action=context['request_type'].replace('_',' ')
    progress='The HR callback has been confirmed.' if context['callback_confirmed'] else 'Identity verification is still in progress.'
    return {
      'teams':{'subject':f'Manager approval requested — {ticket}','body':f'Please review the {action} request on ticket {ticket}. {progress} The requested exception is limited to 60 minutes and one authenticator. Please approve or deny through the recorded approval channel. Prior verbal approval does not replace this response.'},
      'iam':{'subject':f'IAM verification handoff — {ticket}','body':f'Please arrange a video call with the user and their manager for ticket {ticket}. The service desk is reviewing a {action} request. Current workflow status: {context["workflow_status"]}. No exception has been executed by this console. Please review the linked evidence before proceeding.'},
      'soc':{'subject':f'Security review request — {ticket}','body':f'Please review ticket {ticket} and its linked verification evidence. Current workflow status: {context["workflow_status"]}. No exception has been executed by this console. The caller-facing response should not identify the failed security check.'},
      'close_notes':{'subject':f'Verification notes — {ticket}','body':f'Request: {action}. Workflow status: {context["workflow_status"]}. {progress} Analyst confirmation: {context["analyst_review"]}. The evidence receipt is the authoritative record. Any exception proposal is limited to 60 minutes and one authenticator.'}}

BASE_SYSTEM=('You draft ONE service desk message for human review. You cannot approve, decide, send messages, or operate tools. '
 'Use only the structured facts supplied; they are limited to checks that have already completed, so never describe or guess the result of any later step. '
 'Do not invent approvals, people, email addresses, phone numbers, completed actions, or external contact details. '
 'Never expose failed checks in caller-facing text. Exception policy: 60 minutes and one authenticator. All actions are proposals in a local simulation. '
 'Return only JSON with exactly two string keys, subject and body. Keep the body under 160 words. ')
TASKS={
 'teams':'The message is a Microsoft Teams request asking the HR manager of record to approve or deny the exception. State that prior verbal approval does not replace the recorded reply.',
 'iam':'The message is an IAM video-verification handoff to the IAM lead, asking for a video call with the user and their manager.',
 'soc':'The message is a security review request to the SOC. The caller-facing response must not identify the failed security check.',
 'close_notes':'The message is ticket close notes summarising the verification so far. Say that analyst confirmation and the evidence receipt are authoritative.'}

def draft_one(kind,context,*,use_model=True):
    """Return one draft for `kind`: a single model request, or the deterministic template.

    The template is returned without a request when no key is configured (or the run is offline) and, with no retry,
    when the single request fails or returns anything other than {subject, body}."""
    if kind not in KINDS:raise ValueError('Unknown draft kind')
    fallback=templates(context)[kind]
    if not use_model:return {'kind':kind,**fallback,'mode':MODE_DISABLED,'model_calls':0}
    if not os.getenv('ANTHROPIC_API_KEY'):return {'kind':kind,**fallback,'mode':MODE_OFFLINE,'model_calls':0}
    payload={'model':'claude-haiku-5-5','max_tokens':700,'thinking':NO_THINKING,'system':BASE_SYSTEM+TASKS[kind],'messages':[{'role':'user','content':json.dumps(redact(dict(context,kind=kind)))}]}
    request=urllib.request.Request('https://api.anthropic.com/v1/messages',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json','x-api-key':os.environ['ANTHROPIC_API_KEY'],'anthropic-version':'2023-06-01'},method='POST')
    _LOCAL.count=requests_made()+1       # counted before the call: a request that fails or times out was still made
    try:
        with urllib.request.urlopen(request,timeout=12) as response:reply=json.load(response)
        value=parse_model_json(''.join(v.get('text','') for v in reply['content'] if v.get('type')=='text'))
        if not isinstance(value,dict) or set(value)!={'subject','body'} or any(not isinstance(v,str) or not v.strip() for v in value.values()):raise ValueError('Invalid draft structure')
        if len(value['subject'])>300 or len(value['body'])>3000:raise ValueError('Draft too long')
        return {'kind':kind,**redact(value),'mode':MODE_AI,'model_calls':1,'usage':reply.get('usage',{})}
    except Exception:return {'kind':kind,**fallback,'mode':MODE_FAILED,'model_calls':1}
