import { prisma } from "@/lib/db";
import { auth } from "@/lib/auth";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response("Unauthorized", { status: 401 });
  const body = await req.json();
  const note = await prisma.note.create({ data: { body: body.text, userId: session.user.id } });
  return Response.json(note);
}
