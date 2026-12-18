import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";

export async function requireCurrentUser() {
  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { get: (n: string) => cookies().get(n)?.value } });
  const user = (await supabase.auth.getUser()).data.user;
  if (!user) throw new Error("User not found");
  const { data } = await supabase.from("profiles").select("*").eq("user_id", user.id).single();
  return data;
}
