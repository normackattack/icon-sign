-- Icon Electric client signing: one row per document sent for signature.
create table if not exists public.sign_requests (
  token        text primary key default encode(extensions.gen_random_bytes(24), 'hex'),
  job_no       text not null,
  doc          jsonb not null,
  status       text not null default 'sent' check (status in ('sent', 'signed', 'void')),
  created_at   timestamptz not null default now(),
  viewed_at    timestamptz,
  signed_at    timestamptz,
  signer_name  text,
  signer_date  text,
  signature    text,
  signer_agent text,
  synced_at    timestamptz
);
create index if not exists sign_requests_job_no_idx on public.sign_requests (job_no);

-- No direct table access for the public. Clients only reach it through the two functions below.
alter table public.sign_requests enable row level security;
revoke all on table public.sign_requests from anon, authenticated;

-- Read one document by its private link token. Marks it viewed the first time.
create or replace function public.get_sign_request(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare r public.sign_requests;
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 64 then
    return jsonb_build_object('status', 'missing');
  end if;
  select * into r from public.sign_requests where token = p_token;
  if not found then
    return jsonb_build_object('status', 'missing');
  end if;
  if r.status = 'void' then
    return jsonb_build_object('status', 'void', 'job_no', r.job_no);
  end if;
  if r.viewed_at is null then
    update public.sign_requests set viewed_at = now() where token = p_token;
  end if;
  return jsonb_build_object(
    'status', r.status, 'job_no', r.job_no, 'doc', r.doc,
    'signed_at', r.signed_at, 'signer_name', r.signer_name,
    'signer_date', r.signer_date, 'signature', r.signature);
end;
$$;

-- Sign once. Only a document still waiting for a signature can be signed.
create or replace function public.submit_signature(p_token text, p_name text, p_signature text, p_agent text default null)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare r public.sign_requests; n text := btrim(coalesce(p_name, ''));
begin
  if length(n) < 2 or length(n) > 120 then
    return jsonb_build_object('ok', false, 'error', 'name');
  end if;
  if p_signature is null or p_signature not like 'data:image/png;base64,%' or length(p_signature) > 400000 then
    return jsonb_build_object('ok', false, 'error', 'signature');
  end if;
  update public.sign_requests
     set status = 'signed', signed_at = now(), signer_name = n,
         signer_date = to_char(now() at time zone 'America/New_York', 'YYYY-MM-DD'),
         signature = p_signature, signer_agent = left(p_agent, 300)
   where token = p_token and status = 'sent'
  returning * into r;
  if not found then
    return jsonb_build_object('ok', false, 'error', coalesce((select status from public.sign_requests where token = p_token), 'missing'));
  end if;
  return jsonb_build_object('ok', true, 'signed_at', r.signed_at, 'signer_date', r.signer_date);
end;
$$;

revoke all on function public.get_sign_request(text) from public;
revoke all on function public.submit_signature(text, text, text, text) from public;
grant execute on function public.get_sign_request(text) to anon, authenticated;
grant execute on function public.submit_signature(text, text, text, text) to anon, authenticated;
