import NextAuth from "next-auth";
export const { auth, handlers } = NextAuth({ providers: [] });
export async function requireUser() {
  const session = await auth();
  if (!session?.user) throw new Response("Unauthorized", { status: 401 });
  return session.user;
}
