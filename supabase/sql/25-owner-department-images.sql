-- ---------------------------------------------------------------------------
-- 25. Let the site owner upload department card images.
--
-- study-materials is an admin-only bucket (migration 09). The site owner may now
-- edit department cards (migration 24), so the owner may upload images only into
-- the departments/ folder of that bucket. Nothing else in the bucket changes.
-- ---------------------------------------------------------------------------

DROP POLICY IF EXISTS study_materials_owner_department_images ON storage.objects;
CREATE POLICY study_materials_owner_department_images ON storage.objects
  FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'study-materials'
    AND name LIKE 'departments/%'
    AND public.is_site_owner()
  );
