-- System Gestión · Estado de la orden por QR
-- Pegá TODO este texto en Supabase > SQL Editor > New query y tocá «Run». Se puede correr más de una vez.
-- Seguridad:
--   * Nadie puede leer ni escribir las tablas directo (RLS prendido y sin permisos).
--   * Cada negocio escribe solo sus órdenes con su clave secreta (se guarda solo la huella SHA-256).
--   * La página pública solo puede pedir UNA orden por su código al azar; no se pueden listar órdenes.

create table if not exists public.sg_negocios (
  id uuid primary key,
  clave_hash text not null,
  perfil jsonb not null default '{}'::jsonb,
  activo boolean not null default true,
  creado timestamptz not null default now(),
  actualizado timestamptz not null default now()
);

create table if not exists public.sg_ordenes (
  token text primary key,
  negocio_id uuid not null references public.sg_negocios(id) on delete cascade,
  datos jsonb not null,
  actualizado timestamptz not null default now()
);
create index if not exists sg_ordenes_negocio on public.sg_ordenes(negocio_id, actualizado);

alter table public.sg_negocios enable row level security;
alter table public.sg_ordenes enable row level security;
revoke all on public.sg_negocios from anon, authenticated;
revoke all on public.sg_ordenes from anon, authenticated;

create or replace function public.sg_hash(p text) returns text
language sql immutable as $$ select encode(sha256(convert_to(p, 'UTF8')), 'hex') $$;

-- Alta del negocio (la primera vez que prende «Estado online»).
create or replace function public.sg_registrar_negocio(p_id uuid, p_clave text) returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if p_clave is null or length(p_clave) < 32 then raise exception 'Clave inválida'; end if;
  insert into sg_negocios(id, clave_hash) values (p_id, sg_hash(p_clave)) on conflict (id) do nothing;
  return exists(select 1 from sg_negocios where id = p_id and clave_hash = sg_hash(p_clave) and activo);
end $$;

create or replace function public.sg_autorizar(p_id uuid, p_clave text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists(select 1 from sg_negocios where id = p_id and clave_hash = sg_hash(p_clave) and activo) then
    raise exception 'Negocio no autorizado';
  end if;
end $$;

-- Nombre, logo, WhatsApp, dirección y horario que muestra la página.
create or replace function public.sg_publicar_perfil(p_id uuid, p_clave text, p_perfil jsonb) returns boolean
language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  if length(p_perfil::text) > 100000 then raise exception 'Perfil demasiado grande'; end if;
  update sg_negocios set perfil = p_perfil, actualizado = now() where id = p_id;
  return true;
end $$;

-- Publica o actualiza varias órdenes. Borra las que no se tocaron en 120 días.
create or replace function public.sg_publicar_ordenes(p_id uuid, p_clave text, p_ordenes jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare o jsonb; n integer := 0;
begin
  perform sg_autorizar(p_id, p_clave);
  if jsonb_typeof(p_ordenes) <> 'array' or jsonb_array_length(p_ordenes) > 100 then raise exception 'Lote inválido'; end if;
  for o in select * from jsonb_array_elements(p_ordenes) loop
    if length(o->>'token') between 12 and 64 and length((o->'datos')::text) <= 4000 then
      insert into sg_ordenes(token, negocio_id, datos, actualizado) values (o->>'token', p_id, o->'datos', now())
      on conflict (token) do update set datos = excluded.datos, actualizado = now()
        where sg_ordenes.negocio_id = p_id;              -- nunca pisa la orden de otro negocio
      n := n + 1;
    end if;
  end loop;
  delete from sg_ordenes where negocio_id = p_id and actualizado < now() - interval '120 days';
  if (select count(*) from sg_ordenes where negocio_id = p_id) > 20000 then raise exception 'Límite de órdenes'; end if;
  return n;
end $$;

-- Lo único que puede pedir la página pública.
create or replace function public.sg_estado_orden(p_token text) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('orden', o.datos, 'negocio', n.perfil, 'actualizado', o.actualizado)
  from sg_ordenes o join sg_negocios n on n.id = o.negocio_id
  where o.token = p_token and n.activo and length(p_token) between 12 and 64
$$;

revoke all on function public.sg_hash(text) from public, anon, authenticated;
revoke all on function public.sg_autorizar(uuid, text) from public, anon, authenticated;
revoke all on function public.sg_registrar_negocio(uuid, text) from public;
revoke all on function public.sg_publicar_perfil(uuid, text, jsonb) from public;
revoke all on function public.sg_publicar_ordenes(uuid, text, jsonb) from public;
revoke all on function public.sg_estado_orden(text) from public;
grant execute on function public.sg_registrar_negocio(uuid, text) to anon, authenticated;
grant execute on function public.sg_publicar_perfil(uuid, text, jsonb) to anon, authenticated;
grant execute on function public.sg_publicar_ordenes(uuid, text, jsonb) to anon, authenticated;
grant execute on function public.sg_estado_orden(text) to anon, authenticated;

-- ===== Versión 70: el cliente aprueba o rechaza el presupuesto desde la página =====
create table if not exists public.sg_respuestas (
  token text primary key references public.sg_ordenes(token) on delete cascade,
  negocio_id uuid not null references public.sg_negocios(id) on delete cascade,
  decision text not null check (decision in ('aprobado', 'rechazado')),
  comentario text not null default '',
  creado timestamptz not null default now(),
  leido boolean not null default false
);
alter table public.sg_respuestas enable row level security;
revoke all on public.sg_respuestas from anon, authenticated;

-- Lo llama la página. Solo se puede si el taller dejó la orden «Esperando aprobación».
create or replace function public.sg_responder_presupuesto(p_token text, p_decision text, p_comentario text default '')
returns jsonb language plpgsql security definer set search_path = public as $$
declare o record;
begin
  select token, negocio_id, datos into o from sg_ordenes where token = p_token and length(p_token) between 12 and 64;
  if not found then raise exception 'Orden no encontrada'; end if;
  if coalesce((o.datos->>'puede_aprobar')::boolean, false) is not true then
    raise exception 'Este presupuesto ya no se puede responder desde acá';
  end if;
  if p_decision not in ('aprobado', 'rechazado') then raise exception 'Respuesta inválida'; end if;
  insert into sg_respuestas(token, negocio_id, decision, comentario)
    values (o.token, o.negocio_id, p_decision, left(coalesce(p_comentario, ''), 300))
    on conflict (token) do update set decision = excluded.decision, comentario = excluded.comentario,
      creado = now(), leido = false;
  update sg_ordenes set datos = datos || jsonb_build_object('puede_aprobar', false, 'respuesta', p_decision),
    actualizado = now() where token = o.token;
  return jsonb_build_object('ok', true, 'decision', p_decision);
end $$;

-- Lo llama el programa del negocio: respuestas nuevas y confirmación de que ya las anotó.
create or replace function public.sg_leer_respuestas(p_id uuid, p_clave text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  return coalesce((select jsonb_agg(jsonb_build_object('token', token, 'decision', decision,
           'comentario', comentario, 'creado', creado) order by creado)
         from sg_respuestas where negocio_id = p_id and not leido), '[]'::jsonb);
end $$;

create or replace function public.sg_confirmar_respuestas(p_id uuid, p_clave text, p_tokens jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  perform sg_autorizar(p_id, p_clave);
  update sg_respuestas set leido = true
   where negocio_id = p_id and token in (select jsonb_array_elements_text(p_tokens));
  get diagnostics n = row_count;
  return n;
end $$;

revoke all on function public.sg_responder_presupuesto(text, text, text) from public;
revoke all on function public.sg_leer_respuestas(uuid, text) from public;
revoke all on function public.sg_confirmar_respuestas(uuid, text, jsonb) from public;
grant execute on function public.sg_responder_presupuesto(text, text, text) to anon, authenticated;
grant execute on function public.sg_leer_respuestas(uuid, text) to anon, authenticated;
grant execute on function public.sg_confirmar_respuestas(uuid, text, jsonb) to anon, authenticated;

-- ===== Versión 71: ver el negocio desde el celular (datos CIFRADOS: el servidor no puede leerlos) =====
create table if not exists public.sg_paneles (
  id uuid primary key,
  negocio_id uuid not null references public.sg_negocios(id) on delete cascade,
  pin_hash text not null,
  datos text not null,
  actualizado timestamptz not null default now(),
  intentos integer not null default 0,
  bloqueado_hasta timestamptz
);
alter table public.sg_paneles enable row level security;
revoke all on public.sg_paneles from anon, authenticated;

-- Lo llama el programa: sube la foto cifrada del negocio.
create or replace function public.sg_panel_publicar(p_id uuid, p_clave text, p_panel uuid, p_pin_hash text, p_datos text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  if p_pin_hash !~ '^[0-9a-f]{64}$' then raise exception 'PIN inválido'; end if;
  if length(p_datos) > 3000000 then raise exception 'Datos demasiado grandes'; end if;
  insert into sg_paneles(id, negocio_id, pin_hash, datos) values (p_panel, p_id, p_pin_hash, p_datos)
  on conflict (id) do update set datos = excluded.datos, actualizado = now(),
    intentos = case when sg_paneles.pin_hash = excluded.pin_hash then sg_paneles.intentos else 0 end,
    bloqueado_hasta = case when sg_paneles.pin_hash = excluded.pin_hash then sg_paneles.bloqueado_hasta else null end,
    pin_hash = excluded.pin_hash
    where sg_paneles.negocio_id = p_id;
  return true;
end $$;

-- Lo llama el programa cuando se cambia el link (el viejo deja de andar).
create or replace function public.sg_panel_borrar(p_id uuid, p_clave text, p_panel uuid) returns boolean
language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  delete from sg_paneles where id = p_panel and negocio_id = p_id;
  return true;
end $$;

-- Lo llama la página del celular con el PIN. 8 intentos fallidos = 15 minutos bloqueado.
create or replace function public.sg_panel_leer(p_panel uuid, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record; n integer;
begin
  select pa.* into r from sg_paneles pa join sg_negocios ne on ne.id = pa.negocio_id
   where pa.id = p_panel and ne.activo;
  if not found then return jsonb_build_object('ok', false, 'error', 'no_existe'); end if;
  if r.bloqueado_hasta is not null and r.bloqueado_hasta > now() then
    return jsonb_build_object('ok', false, 'error', 'bloqueado',
      'minutos', ceil(extract(epoch from (r.bloqueado_hasta - now())) / 60));
  end if;
  if sg_hash(p_panel::text || ':' || coalesce(p_pin, '')) <> r.pin_hash then
    n := r.intentos + 1;
    if n >= 8 then
      update sg_paneles set intentos = 0, bloqueado_hasta = now() + interval '15 minutes' where id = p_panel;
      return jsonb_build_object('ok', false, 'error', 'bloqueado', 'minutos', 15);
    end if;
    update sg_paneles set intentos = n where id = p_panel;
    return jsonb_build_object('ok', false, 'error', 'pin', 'quedan', 8 - n);
  end if;
  update sg_paneles set intentos = 0, bloqueado_hasta = null where id = p_panel;
  return jsonb_build_object('ok', true, 'datos', r.datos, 'actualizado', r.actualizado);
end $$;

revoke all on function public.sg_panel_publicar(uuid, text, uuid, text, text) from public;
revoke all on function public.sg_panel_borrar(uuid, text, uuid) from public;
revoke all on function public.sg_panel_leer(uuid, text) from public;
grant execute on function public.sg_panel_publicar(uuid, text, uuid, text, text) to anon, authenticated;
grant execute on function public.sg_panel_borrar(uuid, text, uuid) to anon, authenticated;
grant execute on function public.sg_panel_leer(uuid, text) to anon, authenticated;

-- ===== Versión 72: cambios desde el celular (estado, nota y fecha prometida de una orden) =====
-- El pedido viaja CIFRADO con la clave del link: el servidor no lo puede leer ni inventar.
-- Hace falta un segundo PIN («PIN de cambios»). Los errores de PIN suman al mismo bloqueo de 8 intentos.
alter table public.sg_paneles add column if not exists pin_cambios_hash text;

create table if not exists public.sg_comandos (
  id bigserial primary key,
  panel_id uuid not null references public.sg_paneles(id) on delete cascade,
  negocio_id uuid not null references public.sg_negocios(id) on delete cascade,
  datos text not null,
  creado timestamptz not null default now(),
  leido boolean not null default false
);
create index if not exists sg_comandos_panel on public.sg_comandos(panel_id, leido);
alter table public.sg_comandos enable row level security;
revoke all on public.sg_comandos from anon, authenticated;

-- El programa avisa cuál es el PIN de cambios (su huella), o lo borra (null = no se permiten cambios).
create or replace function public.sg_panel_pin_cambios(p_id uuid, p_clave text, p_panel uuid, p_hash text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  if p_hash is not null and p_hash !~ '^[0-9a-f]{64}$' then raise exception 'PIN inválido'; end if;
  update sg_paneles set pin_cambios_hash = p_hash where id = p_panel and negocio_id = p_id;
  return true;
end $$;

-- Lo llama la página: deja el pedido cifrado para que lo recoja la PC del local.
create or replace function public.sg_panel_comando(p_panel uuid, p_pin text, p_pin_cambios text, p_datos text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r record; n integer;
begin
  select pa.* into r from sg_paneles pa join sg_negocios ne on ne.id = pa.negocio_id where pa.id = p_panel and ne.activo;
  if not found then return jsonb_build_object('ok', false, 'error', 'no_existe'); end if;
  if r.pin_cambios_hash is null then return jsonb_build_object('ok', false, 'error', 'sin_permiso'); end if;
  if r.bloqueado_hasta is not null and r.bloqueado_hasta > now() then
    return jsonb_build_object('ok', false, 'error', 'bloqueado',
      'minutos', ceil(extract(epoch from (r.bloqueado_hasta - now())) / 60));
  end if;
  if sg_hash(p_panel::text || ':' || coalesce(p_pin, '')) <> r.pin_hash
     or sg_hash(p_panel::text || ':c:' || coalesce(p_pin_cambios, '')) <> r.pin_cambios_hash then
    n := r.intentos + 1;
    if n >= 8 then
      update sg_paneles set intentos = 0, bloqueado_hasta = now() + interval '15 minutes' where id = p_panel;
      return jsonb_build_object('ok', false, 'error', 'bloqueado', 'minutos', 15);
    end if;
    update sg_paneles set intentos = n where id = p_panel;
    return jsonb_build_object('ok', false, 'error', 'pin', 'quedan', 8 - n);
  end if;
  if length(coalesce(p_datos, '')) not between 20 and 6000 then return jsonb_build_object('ok', false, 'error', 'datos'); end if;
  if (select count(*) from sg_comandos where panel_id = p_panel and not leido) >= 30 then
    return jsonb_build_object('ok', false, 'error', 'muchos');
  end if;
  update sg_paneles set intentos = 0 where id = p_panel;
  insert into sg_comandos(panel_id, negocio_id, datos) values (p_panel, r.negocio_id, p_datos);
  return jsonb_build_object('ok', true);
end $$;

-- Lo llama el programa: pedidos nuevos, y confirmar los que ya aplicó.
create or replace function public.sg_panel_comandos_leer(p_id uuid, p_clave text, p_panel uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  delete from sg_comandos where negocio_id = p_id and leido and creado < now() - interval '7 days';
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'datos', datos, 'creado', creado) order by id)
                   from sg_comandos where panel_id = p_panel and negocio_id = p_id and not leido), '[]'::jsonb);
end $$;

create or replace function public.sg_panel_comandos_cerrar(p_id uuid, p_clave text, p_ids jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  perform sg_autorizar(p_id, p_clave);
  update sg_comandos set leido = true
   where negocio_id = p_id and id in (select (jsonb_array_elements_text(p_ids))::bigint);
  get diagnostics n = row_count;
  return n;
end $$;

revoke all on function public.sg_panel_pin_cambios(uuid, text, uuid, text) from public;
revoke all on function public.sg_panel_comando(uuid, text, text, text) from public;
revoke all on function public.sg_panel_comandos_leer(uuid, text, uuid) from public;
revoke all on function public.sg_panel_comandos_cerrar(uuid, text, jsonb) from public;
grant execute on function public.sg_panel_pin_cambios(uuid, text, uuid, text) to anon, authenticated;
grant execute on function public.sg_panel_comando(uuid, text, text, text) to anon, authenticated;
grant execute on function public.sg_panel_comandos_leer(uuid, text, uuid) to anon, authenticated;
grant execute on function public.sg_panel_comandos_cerrar(uuid, text, jsonb) to anon, authenticated;

-- ===== Versión 73: libreta de notas personales (cifradas con la clave del link) =====
create table if not exists public.sg_notas (
  panel_id uuid primary key references public.sg_paneles(id) on delete cascade,
  datos text not null,
  version integer not null default 0,
  actualizado timestamptz not null default now()
);
alter table public.sg_notas enable row level security;
revoke all on public.sg_notas from anon, authenticated;

-- Control del PIN para mirar (mismo bloqueo de 8 intentos). Devuelve null si está bien, o el error.
create or replace function public.sg_panel_pin_ok(p_panel uuid, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record; n integer;
begin
  select pa.* into r from sg_paneles pa join sg_negocios ne on ne.id = pa.negocio_id where pa.id = p_panel and ne.activo;
  if not found then return jsonb_build_object('ok', false, 'error', 'no_existe'); end if;
  if r.bloqueado_hasta is not null and r.bloqueado_hasta > now() then
    return jsonb_build_object('ok', false, 'error', 'bloqueado',
      'minutos', ceil(extract(epoch from (r.bloqueado_hasta - now())) / 60));
  end if;
  if sg_hash(p_panel::text || ':' || coalesce(p_pin, '')) <> r.pin_hash then
    n := r.intentos + 1;
    if n >= 8 then
      update sg_paneles set intentos = 0, bloqueado_hasta = now() + interval '15 minutes' where id = p_panel;
      return jsonb_build_object('ok', false, 'error', 'bloqueado', 'minutos', 15);
    end if;
    update sg_paneles set intentos = n where id = p_panel;
    return jsonb_build_object('ok', false, 'error', 'pin', 'quedan', 8 - n);
  end if;
  return null;
end $$;

-- Desde el celular (con el PIN para mirar).
create or replace function public.sg_panel_notas_leer(p_panel uuid, p_pin text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare e jsonb; r record;
begin
  e := sg_panel_pin_ok(p_panel, p_pin);
  if e is not null then return e; end if;
  select datos, version into r from sg_notas where panel_id = p_panel;
  return jsonb_build_object('ok', true, 'datos', r.datos, 'version', coalesce(r.version, 0));
end $$;

create or replace function public.sg_panel_notas_guardar(p_panel uuid, p_pin text, p_datos text, p_version integer)
returns jsonb language plpgsql security definer set search_path = public as $$
declare e jsonb; r record;
begin
  e := sg_panel_pin_ok(p_panel, p_pin);
  if e is not null then return e; end if;
  if length(coalesce(p_datos, '')) > 200000 then return jsonb_build_object('ok', false, 'error', 'grande'); end if;
  select datos, version into r from sg_notas where panel_id = p_panel for update;
  if coalesce(r.version, 0) <> coalesce(p_version, 0) then
    return jsonb_build_object('ok', false, 'error', 'conflicto', 'datos', r.datos, 'version', coalesce(r.version, 0));
  end if;
  insert into sg_notas(panel_id, datos, version) values (p_panel, p_datos, 1)
  on conflict (panel_id) do update set datos = excluded.datos, version = sg_notas.version + 1, actualizado = now();
  return jsonb_build_object('ok', true, 'version', coalesce(r.version, 0) + 1);
end $$;

-- Desde el programa de la PC (con la clave del negocio).
create or replace function public.sg_panel_notas_pc(p_id uuid, p_clave text, p_panel uuid) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  perform sg_autorizar(p_id, p_clave);
  select n.datos, n.version into r from sg_notas n join sg_paneles p on p.id = n.panel_id
   where n.panel_id = p_panel and p.negocio_id = p_id;
  return jsonb_build_object('datos', r.datos, 'version', coalesce(r.version, 0));
end $$;

create or replace function public.sg_panel_notas_guardar_pc(p_id uuid, p_clave text, p_panel uuid, p_datos text, p_version integer)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r record;
begin
  perform sg_autorizar(p_id, p_clave);
  if not exists(select 1 from sg_paneles where id = p_panel and negocio_id = p_id) then
    return jsonb_build_object('ok', false, 'error', 'no_existe');
  end if;
  if length(coalesce(p_datos, '')) > 200000 then return jsonb_build_object('ok', false, 'error', 'grande'); end if;
  select datos, version into r from sg_notas where panel_id = p_panel for update;
  if p_version is not null and coalesce(r.version, 0) <> p_version then
    return jsonb_build_object('ok', false, 'error', 'conflicto', 'datos', r.datos, 'version', coalesce(r.version, 0));
  end if;
  insert into sg_notas(panel_id, datos, version) values (p_panel, p_datos, 1)
  on conflict (panel_id) do update set datos = excluded.datos, version = sg_notas.version + 1, actualizado = now();
  return jsonb_build_object('ok', true, 'version', coalesce(r.version, 0) + 1);
end $$;

revoke all on function public.sg_panel_pin_ok(uuid, text) from public, anon, authenticated;
revoke all on function public.sg_panel_notas_leer(uuid, text) from public;
revoke all on function public.sg_panel_notas_guardar(uuid, text, text, integer) from public;
revoke all on function public.sg_panel_notas_pc(uuid, text, uuid) from public;
revoke all on function public.sg_panel_notas_guardar_pc(uuid, text, uuid, text, integer) from public;
grant execute on function public.sg_panel_notas_leer(uuid, text) to anon, authenticated;
grant execute on function public.sg_panel_notas_guardar(uuid, text, text, integer) to anon, authenticated;
grant execute on function public.sg_panel_notas_pc(uuid, text, uuid) to anon, authenticated;
grant execute on function public.sg_panel_notas_guardar_pc(uuid, text, uuid, text, integer) to anon, authenticated;

-- ===== Versión 74: encuesta de satisfacción al entregar =====
create table if not exists public.sg_encuestas (
  token text primary key references public.sg_ordenes(token) on delete cascade,
  negocio_id uuid not null references public.sg_negocios(id) on delete cascade,
  estrellas integer not null check (estrellas between 1 and 5),
  comentario text not null default '',
  creado timestamptz not null default now(),
  leido boolean not null default false
);
alter table public.sg_encuestas enable row level security;
revoke all on public.sg_encuestas from anon, authenticated;

-- Lo llama la página: solo órdenes ENTREGADAS y una sola respuesta por orden.
create or replace function public.sg_encuesta_responder(p_token text, p_estrellas integer, p_comentario text default '')
returns jsonb language plpgsql security definer set search_path = public as $$
declare o record;
begin
  select token, negocio_id, datos into o from sg_ordenes where token = p_token and length(p_token) between 12 and 64;
  if not found then return jsonb_build_object('ok', false, 'error', 'no_existe'); end if;
  if coalesce(o.datos->>'tipo', '') <> 'fin' then return jsonb_build_object('ok', false, 'error', 'no_entregada'); end if;
  if p_estrellas is null or p_estrellas not between 1 and 5 then return jsonb_build_object('ok', false, 'error', 'estrellas'); end if;
  if exists(select 1 from sg_encuestas where token = p_token) then return jsonb_build_object('ok', false, 'error', 'ya'); end if;
  insert into sg_encuestas(token, negocio_id, estrellas, comentario)
    values (p_token, o.negocio_id, p_estrellas, left(coalesce(p_comentario, ''), 500));
  update sg_ordenes set datos = datos || jsonb_build_object('encuesta_ok', p_estrellas) where token = p_token;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.sg_encuestas_leer(p_id uuid, p_clave text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform sg_autorizar(p_id, p_clave);
  return coalesce((select jsonb_agg(jsonb_build_object('token', token, 'estrellas', estrellas, 'comentario', comentario,
           'creado', creado) order by creado) from sg_encuestas where negocio_id = p_id and not leido), '[]'::jsonb);
end $$;

create or replace function public.sg_encuestas_confirmar(p_id uuid, p_clave text, p_tokens jsonb) returns integer
language plpgsql security definer set search_path = public as $$
declare n integer;
begin
  perform sg_autorizar(p_id, p_clave);
  update sg_encuestas set leido = true where negocio_id = p_id and token in (select jsonb_array_elements_text(p_tokens));
  get diagnostics n = row_count;
  return n;
end $$;

revoke all on function public.sg_encuesta_responder(text, integer, text) from public;
revoke all on function public.sg_encuestas_leer(uuid, text) from public;
revoke all on function public.sg_encuestas_confirmar(uuid, text, jsonb) from public;
grant execute on function public.sg_encuesta_responder(text, integer, text) to anon, authenticated;
grant execute on function public.sg_encuestas_leer(uuid, text) to anon, authenticated;
grant execute on function public.sg_encuestas_confirmar(uuid, text, jsonb) to anon, authenticated;

-- Para dar de baja a un negocio (por ejemplo, si deja de pagar):
--   update public.sg_negocios set activo = false where id = 'CÓDIGO-DEL-NEGOCIO';
-- El código del negocio se ve en el programa: Mi Empresa > Estado online.
