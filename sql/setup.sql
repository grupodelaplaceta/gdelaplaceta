-- =====================================================================
-- PlacetaID · configuración de la base de datos (Supabase)
-- Ejecutar completo en el SQL Editor. ANTES cambia la clave secreta
-- de la línea "CAMBIA_ESTA_CLAVE..." por una cadena larga y aleatoria.
-- Esa clave NUNCA va en la web: solo vive en la base de datos.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- 1) La IP la registra la propia base de datos (no la puede falsear la web)
create or replace function public.capturar_ip()
returns trigger language plpgsql as $$
declare h json;
begin
  h := coalesce(nullif(current_setting('request.headers', true), ''), '{}')::json;
  new.ip_registro := trim(split_part(coalesce(h->>'x-forwarded-for', ''), ',', 1));
  new.ip_ultimo_acceso := new.ip_registro;
  return new;
end $$;

drop trigger if exists trg_capturar_ip on public.solicitantes;
create trigger trg_capturar_ip
before insert on public.solicitantes
for each row execute function public.capturar_ip();

-- 2) Alta: valida, genera DIP y alias aleatorios, guarda el DNI solo cifrado
create or replace function public.registrar_solicitante(
  p_nombre text, p_apellidos text, p_dni text, p_email text, p_nacimiento date
) returns json language plpgsql security definer set search_path = public, extensions as $$
declare
  v_doc text := upper(regexp_replace(coalesce(p_dni, ''), '[\s-]', '', 'g'));
  v_norm text;
  v_hash text;
  v_edad integer;
  v_inicial text;
  v_dip text;
  v_alias text;
  v_intentos integer := 0;
begin
  v_edad := date_part('year', age(current_date, p_nacimiento))::int;
  if v_edad < 16 then return json_build_object('status', 'menor'); end if;

  -- NIE (X/Y/Z) pasa a DNI numérico antes de cifrar, para detectar duplicados
  v_norm := regexp_replace(v_doc, '^X', '0');
  v_norm := regexp_replace(v_norm, '^Y', '1');
  v_norm := regexp_replace(v_norm, '^Z', '2');
  v_hash := encode(extensions.hmac(v_norm, 'CAMBIA_ESTA_CLAVE_SECRETA_LARGA_Y_ALEATORIA', 'sha256'), 'hex');

  if exists (select 1 from public.solicitantes where hash_credencial = v_hash) then
    return json_build_object('status', 'duplicado');
  end if;

  v_inicial := upper(left(split_part(p_apellidos, ' ', 1), 1));
  if v_inicial !~ '^[A-Z]$' then v_inicial := 'X'; end if;

  -- DIP: 8 cifras aleatorias + inicial del primer apellido (sin relación con el DNI)
  loop
    v_dip := lpad(floor(random() * 100000000)::int::text, 8, '0') || v_inicial;
    exit when not exists (select 1 from public.solicitantes where dip = v_dip);
    v_intentos := v_intentos + 1;
    if v_intentos > 20 then raise exception 'no_dip_disponible'; end if;
  end loop;

  -- Alias: nombre.apellido + 4 cifras, único
  v_intentos := 0;
  loop
    v_alias := regexp_replace(lower(split_part(p_nombre, ' ', 1)), '[^a-z0-9]', '', 'g')
            || '.' || regexp_replace(lower(split_part(p_apellidos, ' ', 1)), '[^a-z0-9]', '', 'g')
            || floor(random() * 9000 + 1000)::int::text;
    exit when not exists (select 1 from public.solicitantes where alias = v_alias);
    v_intentos := v_intentos + 1;
    if v_intentos > 20 then raise exception 'no_alias_disponible'; end if;
  end loop;

  insert into public.solicitantes
    (alias, nombre_real, email, fecha_nacimiento, edad, dip, hash_credencial)
  values
    (v_alias, trim(p_nombre) || ' ' || trim(p_apellidos), lower(trim(p_email)),
     p_nacimiento::text, v_edad, v_dip, v_hash);

  return json_build_object('status', 'ok', 'dip', v_dip);
end $$;

-- 3) Activación: pone la contraseña (cifrada en el servidor) a una identidad sin contraseña
create or replace function public.activar_identidad(p_dip text, p_password text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare fila public.solicitantes%rowtype;
begin
  if p_password is null or length(p_password) < 8 then return 'clave_corta'; end if;
  select * into fila from public.solicitantes where dip = upper(p_dip);
  if not found then return 'no_encontrado'; end if;
  if fila.password_hash is not null then return 'ya_activada'; end if;
  update public.solicitantes
     set password_hash = crypt(p_password, gen_salt('bf')), ultimo_acceso = now()
   where id = fila.id;
  return 'ok';
end $$;

-- 4) Seguridad: la clave pública NO puede leer ni escribir la tabla.
--    Solo puede usar las dos funciones anteriores.
alter table public.solicitantes enable row level security;
drop policy if exists "alta publica: solo insertar" on public.solicitantes;

revoke all on function public.registrar_solicitante(text, text, text, text, date) from public;
revoke all on function public.activar_identidad(text, text) from public;
grant execute on function public.registrar_solicitante(text, text, text, text, date) to anon;
grant execute on function public.activar_identidad(text, text) to anon;
