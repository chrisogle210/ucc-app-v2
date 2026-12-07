1. Run setup.sql in Supabase SQL Editor (Run and enable RLS).
2. In Authentication > URL Configuration set Site URL and allowed redirect to https://chrisogle210.github.io/ucc-app-v2/admin.html.
3. Upload admin.html, index.html and ucc-config.js to GitHub root. Keep assets and content.json unchanged. Do not upload setup.sql.
4. Test login, logout, anonymous access, publish a harmless test announcement.
Known limits: ministry-scoped roles view only; role changes via Supabase dashboard; cloud drafts are private and text-only; no approval queue yet. Media is public when uploaded, including before publish. No confidential information.
