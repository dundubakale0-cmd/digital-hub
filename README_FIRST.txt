DIGITAL HUB — FREE PILOT UPGRADE KIT
===================================

IMPORTANT: This ZIP is the secure database foundation and setup kit, NOT a finished live wallet application. Do not replace your live Render index.html with this kit yet.

Why: Your Supabase project has not been created/configured yet. A genuinely shared multi-device app needs Supabase Auth, database tables, Row Level Security, and server-side actions. The existing V13 browser-local app has demo credentials and localStorage and must not be used for real customer funds.

CONTENTS
- supabase/schema.sql : database tables, row-level security, and guarded manager functions
- slice_qr.png : the Slice QR image you supplied
- CONFIGURATION.txt : exact setup order and safety notes

NEXT STEPS
1. Create a Supabase Free project.
2. Open SQL Editor in Supabase and run schema.sql.
3. Create the manager account through Supabase Authentication (do not put its password in GitHub).
4. Set the manager's role using the protected SQL instruction in CONFIGURATION.txt, after replacing the placeholder with the manager's Auth user UUID.
5. Only then wire the website frontend to Supabase using the project URL and publishable key. Never put a secret/service_role key in browser code or GitHub.

LIMITATIONS
- Free Supabase projects can pause after one week of inactivity and do not include automatic backups. Do not treat this as production-safe.
- This is a pilot ledger foundation, not an RBI-authorised payment wallet. No real-money custody, transfer, or payment verification is enabled.
- A UTR or screenshot is not proof of payment. Verify in your Slice/business account independently before approving any pilot record.
