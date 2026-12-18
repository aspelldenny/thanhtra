import { createClient } from "@supabase/supabase-js";
import { requireCurrentUser } from "@/lib/server/profile";

export async function POST(req: Request) {
  const { invoiceId, note } = await req.json();
  const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  const profile = await requireCurrentUser();
  await supabaseAdmin.from("invoice_log").insert({ invoice_id: invoiceId, user_id: profile.user_id });
  await supabaseAdmin.from("invoices").update({ note }).eq("id", invoiceId);
  return new Response("ok");
}
