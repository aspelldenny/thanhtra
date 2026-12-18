import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUser();
  const { id } = await params;
  const note = await prisma.note.findFirst({ where: { id, userId: user.id } });
  if (!note) return new Response("Not found", { status: 404 });
  return Response.json(note);
}
