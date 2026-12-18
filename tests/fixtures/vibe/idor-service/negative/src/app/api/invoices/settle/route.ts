import { createClient } from "@supabase/supabase-js";
import { requireCurrentUser } from "@/lib/server/profile";

export async function POST(req: Request) {
  const { invoiceId, note } = await req.json();
  const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  const profile = await requireCurrentUser();
  const { data: invoice } = await supabaseAdmin.from("invoices").select("*").eq("id", invoiceId).single();
  if (!invoice || invoice.user_id !== profile.user_id) return new Response("Not found", { status: 404 });
  await supabaseAdmin.from("invoices").update({ note }).eq("id", invoiceId);
  return new Response("ok");
}
