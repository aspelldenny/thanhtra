"use server";
import { createServerAdminClient } from "@/lib/supabase/admin";
import { createSSRClient } from "@/lib/supabase/server";

export async function saveTheme(userId: string, theme: string) {
  const client = await createSSRClient();
  const { data: { user } } = await client.auth.getUser();
  if (!user) return false;
  const admin = await createServerAdminClient();
  const { error } = await admin.from("preferences").upsert({ user_id: userId, theme });
  return !error;
}
