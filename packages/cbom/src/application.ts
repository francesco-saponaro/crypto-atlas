import { z } from "zod";
import { endpointId } from "./endpoint-id.js";

// What a client may send to create an application, e.g. { name: "Shop", endpoints: ["shop.example.com:443"] }.
// The same limits as the database's rules, checked first here, so a bad request gets a clear answer.
export const NewApplicationSchema = z.strictObject({
  name: z.string().trim().min(1).max(100), // " Shop " becomes "Shop" (the database refuses spaces around a name)
  description: z.string().max(500).optional(),
  endpoints: z
    .array(z.string().min(3).max(260))
    .min(1) // an application with no servers means nothing
    .max(100)
    // "Shop.Example.com:443" is cleaned into "shop.example.com:443" by endpointId(), so it matches the inventory
    .transform((ids, ctx) => {
      const clean: string[] = [];
      for (const id of ids) {
        const colon = id.lastIndexOf(":");
        try {
          clean.push(endpointId(id.slice(0, colon), Number(id.slice(colon + 1))));
        } catch {
          ctx.addIssue({ code: "custom", message: `not a host:port: ${id.slice(0, 60)}` });
        }
      }
      return [...new Set(clean)]; // the same server listed twice counts once
    }),
});

export type NewApplication = z.infer<typeof NewApplicationSchema>;
