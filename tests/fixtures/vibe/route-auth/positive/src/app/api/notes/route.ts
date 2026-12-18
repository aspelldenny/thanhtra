import { prisma } from "@/lib/db";

// Relies on middleware.ts only.
export async function POST(req: Request) {
  const body = await req.json();
  const note = await prisma.note.create({ data: { body: body.text, userId: body.userId } });
  return Response.json(note);
}
