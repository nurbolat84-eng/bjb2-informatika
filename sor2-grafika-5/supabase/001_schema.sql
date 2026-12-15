-- СОР №2 · Информатика 5 · Графика и ИИ: база результатов
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table private.sor2_key(
  ord int primary key, part text unique not null, typ text not null,
  pts numeric not null, half int, k jsonb not null);

create table private.sor2_cfg(
  id int primary key default 1 check (id = 1),
  teacher_hash text not null);

create table public.sor2_attempts(
  id bigint generated always as identity primary key,
  aid text unique not null check (length(aid) between 6 and 40),
  tok_hash text,
  src text not null default 'auto' check (src in ('auto','code')),
  name text not null check (length(name) between 1 and 80),
  cls text not null check (length(cls) between 1 and 30),
  stage text not null default 'test' check (stage in ('test','done')),
  t0 timestamptz,
  started_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  finished_at timestamptz,
  why text,
  cur int,
  viol jsonb not null default '[]',
  ans jsonb not null default '{}',
  perm jsonb,
  per jsonb, raw numeric, pen numeric, fin numeric);
alter table public.sor2_attempts enable row level security;
revoke all on public.sor2_attempts from anon, authenticated;

-- балл есептеу (беттегі score() функциясымен бірдей ереже)
create or replace function private.sor2_score(p_ans jsonb) returns jsonb
language plpgsql stable set search_path = '' as $$
declare r record; a jsonb; s numeric; c int; n int; per jsonb := '[]'; raw numeric := 0;
  col text; kk jsonb; vv jsonb; colper numeric;
begin
  for r in select * from private.sor2_key order by ord loop
    a := p_ans -> r.part; s := 0;
    if a is not null and jsonb_typeof(a) <> 'null' then
      if r.typ = 'mcq' then
        if a = r.k then s := r.pts; end if;
      elsif r.typ in ('match','tf') and jsonb_typeof(a) = 'array' then
        select count(*) into c from jsonb_array_elements(r.k) with ordinality e(x,i) where a -> (i::int - 1) = x;
        n := jsonb_array_length(r.k);
        if r.typ = 'match' then s := case when c = n then r.pts when c >= r.half then r.pts/2 else 0 end;
        else s := c * r.pts / n; end if;
      elsif r.typ = 'table' and jsonb_typeof(a) = 'object' then
        colper := r.pts / (select count(*) from jsonb_object_keys(r.k));
        for col in select jsonb_object_keys(r.k) loop
          kk := r.k -> col; vv := a -> col;
          if vv is not null and jsonb_typeof(vv) = 'array' then
            select count(*) into c from jsonb_array_elements(kk) with ordinality e(x,i) where vv -> (i::int - 1) = x;
            n := jsonb_array_length(kk);
            s := s + case when c = n then colper when c = n - 1 then colper/2 else 0 end;
          end if;
        end loop;
      end if;
    end if;
    s := round(s, 2);
    per := per || to_jsonb(s); raw := raw + s;
  end loop;
  return jsonb_build_object('per', per, 'raw', raw);
end $$;

create or replace function private.sor2_check(p_viol jsonb, p_ans jsonb, p_perm jsonb) returns void
language plpgsql immutable set search_path = '' as $$
begin
  if p_viol is not null and (jsonb_typeof(p_viol) <> 'array' or jsonb_array_length(p_viol) > 60) then raise exception 'bad viol'; end if;
  if p_ans is not null and (jsonb_typeof(p_ans) <> 'object' or length(p_ans::text) > 8000) then raise exception 'bad ans'; end if;
  if p_perm is not null and (jsonb_typeof(p_perm) <> 'object' or length(p_perm::text) > 2000) then raise exception 'bad perm'; end if;
end $$;

create or replace function private.sor2_res(r public.sor2_attempts) returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object('per', r.per, 'raw', r.raw, 'pen', r.pen, 'fin', r.fin, 'why', r.why,
    'at', round(extract(epoch from r.finished_at) * 1000));
$$;

-- жазбаны ашу немесе жаңарту; оқушының токенімен ғана
create or replace function private.sor2_upsert(p_aid text, p_tok text, p_name text, p_cls text, p_t0 bigint,
  p_viol jsonb, p_ans jsonb, p_perm jsonb, p_cur int) returns public.sor2_attempts
language plpgsql set search_path = '' as $$
declare h text; r public.sor2_attempts;
begin
  if p_tok is null or length(p_tok) < 16 or length(p_tok) > 64 then raise exception 'bad token'; end if;
  perform private.sor2_check(p_viol, p_ans, p_perm);
  h := encode(extensions.digest(p_tok, 'sha256'), 'hex');
  select * into r from public.sor2_attempts where aid = p_aid for update;
  if not found then
    insert into public.sor2_attempts(aid, tok_hash, name, cls, t0, viol, ans, perm, cur)
    values (p_aid, h, left(trim(p_name), 80), left(trim(p_cls), 30),
      case when p_t0 > 0 then to_timestamp(p_t0 / 1000.0) end,
      coalesce(p_viol, '[]'), coalesce(p_ans, '{}'), p_perm, p_cur)
    returning * into r;
    return r;
  end if;
  if r.tok_hash is distinct from h then raise exception 'forbidden' using errcode = '42501'; end if;
  if r.stage = 'done' then return r; end if;
  update public.sor2_attempts set
    viol = case when jsonb_array_length(coalesce(p_viol, '[]')) >= jsonb_array_length(r.viol) then coalesce(p_viol, '[]') else r.viol end,
    ans = coalesce(p_ans, r.ans), perm = coalesce(r.perm, p_perm), cur = coalesce(p_cur, r.cur), updated_at = now()
  where id = r.id returning * into r;
  return r;
end $$;

create or replace function public.sor2_save(p_aid text, p_tok text, p_name text, p_cls text, p_t0 bigint,
  p_viol jsonb, p_ans jsonb, p_perm jsonb, p_cur int) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.sor2_attempts;
begin
  r := private.sor2_upsert(p_aid, p_tok, p_name, p_cls, p_t0, p_viol, p_ans, p_perm, p_cur);
  return jsonb_build_object('stage', r.stage, 'res', case when r.stage = 'done' then private.sor2_res(r) end);
end $$;

create or replace function public.sor2_finish(p_aid text, p_tok text, p_name text, p_cls text, p_t0 bigint,
  p_viol jsonb, p_ans jsonb, p_perm jsonb, p_why text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.sor2_attempts; sc jsonb; v_pen numeric;
begin
  r := private.sor2_upsert(p_aid, p_tok, p_name, p_cls, p_t0, p_viol, p_ans, p_perm, null);
  if r.stage <> 'done' then
    sc := private.sor2_score(r.ans);
    v_pen := least(jsonb_array_length(r.viol), 12);
    update public.sor2_attempts set stage = 'done', finished_at = now(), updated_at = now(),
      why = case when p_why in ('user','time','viol') then p_why else 'user' end,
      per = sc -> 'per', raw = (sc ->> 'raw')::numeric, pen = v_pen,
      fin = greatest(0, (sc ->> 'raw')::numeric - v_pen)
    where id = r.id returning * into r;
  end if;
  return jsonb_build_object('stage', r.stage, 'res', private.sor2_res(r));
end $$;

create or replace function public.sor2_state(p_aid text, p_tok text) returns jsonb
language plpgsql security definer stable set search_path = '' as $$
declare r public.sor2_attempts;
begin
  select * into r from public.sor2_attempts where aid = p_aid;
  if not found then return jsonb_build_object('stage', 'missing'); end if;
  if r.tok_hash is distinct from encode(extensions.digest(coalesce(p_tok, ''), 'sha256'), 'hex') then
    raise exception 'forbidden' using errcode = '42501'; end if;
  return jsonb_build_object('stage', r.stage, 'res', case when r.stage = 'done' then private.sor2_res(r) end);
end $$;

-- мұғалім функциялары (құпиясөзбен)
create or replace function private.sor2_auth(p_pass text) returns void
language plpgsql set search_path = '' as $$
begin
  if p_pass is null or not exists (select 1 from private.sor2_cfg where teacher_hash = extensions.crypt(p_pass, teacher_hash)) then
    perform pg_sleep(1);
    raise exception 'auth' using errcode = '28P01';
  end if;
end $$;

create or replace function public.sor2_t_list(p_pass text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform private.sor2_auth(p_pass);
  return coalesce((select jsonb_agg(jsonb_build_object(
      'id', a.id, 'aid', a.aid, 'src', a.src, 'name', a.name, 'cls', a.cls, 'stage', a.stage,
      't0', round(extract(epoch from coalesce(a.t0, a.started_at)) * 1000),
      'start', round(extract(epoch from a.started_at) * 1000),
      'upd', round(extract(epoch from a.updated_at) * 1000),
      'viol', a.viol, 'ans', a.ans, 'cur', a.cur,
      'res', case when a.stage = 'done' then private.sor2_res(a) end) order by a.id)
    from public.sor2_attempts a), '[]');
end $$;

create or replace function public.sor2_t_delete(p_pass text, p_ids bigint[]) returns int
language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  perform private.sor2_auth(p_pass);
  delete from public.sor2_attempts where id = any(p_ids);
  get diagnostics n = row_count;
  return n;
end $$;

create or replace function public.sor2_t_passwd(p_pass text, p_new text) returns text
language plpgsql security definer set search_path = '' as $$
begin
  perform private.sor2_auth(p_pass);
  if p_new is null or length(p_new) < 8 then raise exception 'short'; end if;
  update private.sor2_cfg set teacher_hash = extensions.crypt(p_new, extensions.gen_salt('bf'));
  return 'ok';
end $$;

-- қолмен келген кодтар: сервер бағалайды
create or replace function public.sor2_t_import(p_pass text, p_rows jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare e jsonb; added int := 0; dup int := 0; bad int := 0; sc jsonb; v_pen numeric; v jsonb; a jsonb; r public.sor2_attempts;
begin
  perform private.sor2_auth(p_pass);
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 200 then raise exception 'bad rows'; end if;
  for e in select * from jsonb_array_elements(p_rows) loop
    begin
      v := coalesce(e -> 'viol', '[]'); a := coalesce(e -> 'ans', '{}');
      perform private.sor2_check(v, a, null);
      select * into r from public.sor2_attempts where aid = e ->> 'aid' for update;
      if found and r.stage = 'done' then dup := dup + 1; continue; end if;
      if found then
        if jsonb_array_length(r.viol) > jsonb_array_length(v) then v := r.viol; end if;
        sc := private.sor2_score(a);
        v_pen := least(jsonb_array_length(v), 12);
        update public.sor2_attempts set src = 'code', stage = 'done', ans = a, viol = v, updated_at = now(),
          finished_at = to_timestamp((e ->> 'at')::numeric / 1000),
          why = case when e ->> 'why' in ('user','time','viol') then e ->> 'why' else 'user' end,
          per = sc -> 'per', raw = (sc ->> 'raw')::numeric, pen = v_pen,
          fin = greatest(0, (sc ->> 'raw')::numeric - v_pen)
        where id = r.id;
        added := added + 1; continue;
      end if;
      sc := private.sor2_score(a);
      v_pen := least(jsonb_array_length(v), 12);
      insert into public.sor2_attempts(aid, src, name, cls, stage, t0, started_at, updated_at, finished_at, why, viol, ans, per, raw, pen, fin)
      values (e ->> 'aid', 'code', left(trim(e ->> 'name'), 80), left(trim(e ->> 'cls'), 30), 'done',
        to_timestamp((e ->> 't0')::numeric / 1000), to_timestamp((e ->> 't0')::numeric / 1000), now(),
        to_timestamp((e ->> 'at')::numeric / 1000),
        case when e ->> 'why' in ('user','time','viol') then e ->> 'why' else 'user' end,
        v, a, sc -> 'per', (sc ->> 'raw')::numeric, v_pen, greatest(0, (sc ->> 'raw')::numeric - v_pen));
      added := added + 1;
    exception when others then bad := bad + 1;
    end;
  end loop;
  return jsonb_build_object('added', added, 'dup', dup, 'bad', bad);
end $$;

revoke execute on all functions in schema private from public, anon, authenticated;
revoke execute on function public.sor2_save, public.sor2_finish, public.sor2_state,
  public.sor2_t_list, public.sor2_t_delete, public.sor2_t_passwd, public.sor2_t_import from public, authenticated;
grant execute on function public.sor2_save, public.sor2_finish, public.sor2_state,
  public.sor2_t_list, public.sor2_t_delete, public.sor2_t_passwd, public.sor2_t_import to anon;

-- Ключ ответов (private.sor2_key) и пароль учителя (private.sor2_cfg) в этом файле не хранятся: они есть только в базе данных.
