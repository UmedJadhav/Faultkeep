import { z } from "zod";

// Configure before constructing any application schema. Strict CSP blocks
// Zod's Function probe even when it catches the error and falls back.
z.config({ jitless: true });

export { z };
