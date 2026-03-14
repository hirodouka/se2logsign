import { NextRequest } from "next/server";
import { profile } from "@/controllers/auth-controller";

export async function GET(request: NextRequest) {
  return profile(request);
}
