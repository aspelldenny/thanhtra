"use server";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth";

export async function deleteNote(id: string) {
  const user = await requireUser();
  await prisma.note.deleteMany({ where: { id, userId: user.id } });
}
