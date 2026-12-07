-- ---------------------------------------------------------------------------
-- 21. Site content editor (owner only). Edits happen on the student page.
--
-- site_items holds editable blocks. Each block has a draft and a published copy.
-- Students read only published copies, through the function get_site_content().
-- Every save, publish, restore and delete is recorded in site_item_versions,
-- and the last 20 versions per item are kept (undo and edit log).
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.is_site_owner()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT pg_catalog.lower(COALESCE(auth.jwt() ->> 'email', '')) = 'princeji9305@gmail.com';
$function$;
REVOKE ALL ON FUNCTION public.is_site_owner() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_site_owner() TO authenticated;

CREATE TABLE IF NOT EXISTS public.site_items (
  key text PRIMARY KEY CHECK (char_length(key) BETWEEN 1 AND 120),
  kind text NOT NULL CHECK (kind IN ('text', 'faq', 'dept', 'banner')),
  sort_order integer NOT NULL DEFAULT 0,
  draft jsonb NOT NULL DEFAULT '{}'::jsonb,
  published jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz
);

CREATE TABLE IF NOT EXISTS public.site_item_versions (
  id bigserial PRIMARY KEY,
  item_key text NOT NULL,
  action text NOT NULL CHECK (action IN ('draft', 'publish', 'restore', 'delete')),
  snapshot jsonb,
  actor_email text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS site_item_versions_key_idx ON public.site_item_versions (item_key, created_at DESC);

ALTER TABLE public.site_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.site_item_versions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.site_items FROM PUBLIC, anon, authenticated;
REVOKE ALL ON public.site_item_versions FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.site_items TO authenticated;
GRANT SELECT ON public.site_item_versions TO authenticated;

DO $policy$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'site_items' AND policyname = 'site_items_owner_select') THEN
    CREATE POLICY site_items_owner_select ON public.site_items FOR SELECT TO authenticated USING (public.is_site_owner());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'site_item_versions' AND policyname = 'site_item_versions_owner_select') THEN
    CREATE POLICY site_item_versions_owner_select ON public.site_item_versions FOR SELECT TO authenticated USING (public.is_site_owner());
  END IF;
END
$policy$;

-- Public read: published copies only. Draft columns are never returned.
CREATE OR REPLACE FUNCTION public.get_site_content()
RETURNS TABLE (key text, kind text, sort_order integer, value jsonb, published_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT i.key, i.kind, i.sort_order, i.published, i.published_at
  FROM public.site_items i
  WHERE i.published IS NOT NULL
  ORDER BY i.sort_order, i.key;
$function$;
REVOKE ALL ON FUNCTION public.get_site_content() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_site_content() TO anon, authenticated;

-- Writes go through these functions only.
CREATE OR REPLACE FUNCTION public.site_save_draft(p_key text, p_kind text, p_sort integer, p_draft jsonb)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NOT public.is_site_owner() THEN RAISE EXCEPTION 'Only the site owner can edit content.'; END IF;
  IF p_kind NOT IN ('text', 'faq', 'dept', 'banner') THEN RAISE EXCEPTION 'Unknown content kind.'; END IF;
  IF p_draft IS NULL OR pg_catalog.jsonb_typeof(p_draft) <> 'object' THEN RAISE EXCEPTION 'Draft must be an object.'; END IF;
  INSERT INTO public.site_items (key, kind, sort_order, draft, updated_at)
  VALUES (p_key, p_kind, COALESCE(p_sort, 0), p_draft, pg_catalog.now())
  ON CONFLICT (key) DO UPDATE
    SET kind = EXCLUDED.kind, sort_order = EXCLUDED.sort_order, draft = EXCLUDED.draft, updated_at = EXCLUDED.updated_at;
  INSERT INTO public.site_item_versions (item_key, action, snapshot, actor_email)
  VALUES (p_key, 'draft', p_draft, pg_catalog.lower(COALESCE(auth.jwt() ->> 'email', '')));
  PERFORM public.site_prune_versions(p_key);
END;
$function$;

CREATE OR REPLACE FUNCTION public.site_prune_versions(p_key text)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $function$
  DELETE FROM public.site_item_versions
  WHERE item_key = p_key
    AND id NOT IN (
      SELECT id FROM public.site_item_versions WHERE item_key = p_key ORDER BY created_at DESC, id DESC LIMIT 20
    );
$function$;

CREATE OR REPLACE FUNCTION public.site_publish_item(p_key text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_draft jsonb;
BEGIN
  IF NOT public.is_site_owner() THEN RAISE EXCEPTION 'Only the site owner can publish content.'; END IF;
  SELECT draft INTO v_draft FROM public.site_items WHERE key = p_key;
  IF v_draft IS NULL THEN RAISE EXCEPTION 'Item not found.'; END IF;
  UPDATE public.site_items SET published = v_draft, published_at = pg_catalog.now() WHERE key = p_key;
  INSERT INTO public.site_item_versions (item_key, action, snapshot, actor_email)
  VALUES (p_key, 'publish', v_draft, pg_catalog.lower(COALESCE(auth.jwt() ->> 'email', '')));
  PERFORM public.site_prune_versions(p_key);
END;
$function$;

CREATE OR REPLACE FUNCTION public.site_restore_version(p_version_id bigint)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_key text;
  v_snapshot jsonb;
BEGIN
  IF NOT public.is_site_owner() THEN RAISE EXCEPTION 'Only the site owner can restore content.'; END IF;
  SELECT item_key, snapshot INTO v_key, v_snapshot FROM public.site_item_versions WHERE id = p_version_id;
  IF v_key IS NULL OR v_snapshot IS NULL THEN RAISE EXCEPTION 'Version not found.'; END IF;
  UPDATE public.site_items SET draft = v_snapshot, updated_at = pg_catalog.now() WHERE key = v_key;
  IF NOT FOUND THEN RAISE EXCEPTION 'Item no longer exists.'; END IF;
  INSERT INTO public.site_item_versions (item_key, action, snapshot, actor_email)
  VALUES (v_key, 'restore', v_snapshot, pg_catalog.lower(COALESCE(auth.jwt() ->> 'email', '')));
  PERFORM public.site_prune_versions(v_key);
END;
$function$;

CREATE OR REPLACE FUNCTION public.site_delete_item(p_key text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_draft jsonb;
BEGIN
  IF NOT public.is_site_owner() THEN RAISE EXCEPTION 'Only the site owner can delete content.'; END IF;
  SELECT draft INTO v_draft FROM public.site_items WHERE key = p_key;
  DELETE FROM public.site_items WHERE key = p_key;
  INSERT INTO public.site_item_versions (item_key, action, snapshot, actor_email)
  VALUES (p_key, 'delete', v_draft, pg_catalog.lower(COALESCE(auth.jwt() ->> 'email', '')));
  PERFORM public.site_prune_versions(p_key);
END;
$function$;

REVOKE ALL ON FUNCTION public.site_save_draft(text, text, integer, jsonb) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.site_publish_item(text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.site_restore_version(bigint) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.site_delete_item(text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.site_prune_versions(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.site_save_draft(text, text, integer, jsonb) TO authenticated;
GRANT EXECUTE ON FUNCTION public.site_publish_item(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.site_restore_version(bigint) TO authenticated;
GRANT EXECUTE ON FUNCTION public.site_delete_item(text) TO authenticated;

-- Images for the site (owner uploads only). Public bucket: files are readable by URL.
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('site-media', 'site-media', true, 2097152, ARRAY['image/jpeg', 'image/png', 'image/webp'])
ON CONFLICT (id) DO UPDATE
  SET public = EXCLUDED.public, file_size_limit = EXCLUDED.file_size_limit, allowed_mime_types = EXCLUDED.allowed_mime_types;

DO $policy$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'site_media_owner_insert') THEN
    CREATE POLICY site_media_owner_insert ON storage.objects FOR INSERT TO authenticated
      WITH CHECK (bucket_id = 'site-media' AND public.is_site_owner());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'site_media_owner_update') THEN
    CREATE POLICY site_media_owner_update ON storage.objects FOR UPDATE TO authenticated
      USING (bucket_id = 'site-media' AND public.is_site_owner()) WITH CHECK (bucket_id = 'site-media' AND public.is_site_owner());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects' AND policyname = 'site_media_owner_delete') THEN
    CREATE POLICY site_media_owner_delete ON storage.objects FOR DELETE TO authenticated
      USING (bucket_id = 'site-media' AND public.is_site_owner());
  END IF;
END
$policy$;
