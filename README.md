# Grupo de La Placeta · web

Sitio estático de una sola página (`index.html`) con la carpeta `img/`.

## 1. Base de datos (Supabase)
1. Abre el SQL Editor de tu proyecto.
2. Abre `sql/setup.sql`, cambia `CAMBIA_ESTA_CLAVE_SECRETA_LARGA_Y_ALEATORIA` por una clave larga y aleatoria, y ejecuta el archivo completo.

## 2. Publicar en Vercel
1. Sube esta carpeta a un repositorio de GitHub (o usa la CLI de Vercel).
2. En Vercel: **Add New → Project**, importa el repositorio.
3. Framework Preset: **Other**. Build Command: vacío. Output Directory: vacío (la raíz).
4. **Deploy**.

La clave pública de Supabase que aparece en `index.html` es de uso público: la seguridad depende del `setup.sql` (RLS y funciones).
