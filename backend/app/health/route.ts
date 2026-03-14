import { health } from "@/controllers/app-controller";

export async function GET() {
  return health();
}
