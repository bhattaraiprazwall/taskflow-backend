import { z } from "zod";

export const createTaskSchema = z.object({
  title: z
    .string({
      error: (issue) =>
        issue.code === "invalid_type"
          ? "Title is required and must be a string"
          : "Invalid title",
    })
    .trim()
    .min(1, "Title is required")
    .max(160, "Title must not exceed 160 characters"),
  description: z
    .string()
    .trim()
    .max(5000, "Description must not exceed 5000 characters")
    .optional()
    .nullable(),
  status: z
    .enum(["TODO", "IN_PROGRESS", "COMPLETED"])
    .optional()
    .default("TODO"),
  priority: z
    .enum(["LOW", "MEDIUM", "HIGH"])
    .optional()
    .default("MEDIUM"),
  dueAt: z
    .string()
    .datetime({ message: "dueAt must be a valid ISO 8601 datetime string" })
    .optional()
    .nullable(),
});

export type CreateTaskInput = z.infer<typeof createTaskSchema>;

export const taskIdParamSchema = z.object({
  id: z.string().uuid("Invalid task ID format"),
});

export const updateTaskSchema = z
  .object({
    title: z
      .string()
      .trim()
      .min(1, "Title must not be empty")
      .max(160, "Title must not exceed 160 characters")
      .optional(),
    description: z
      .string()
      .trim()
      .max(5000, "Description must not exceed 5000 characters")
      .optional()
      .nullable(),
    status: z.enum(["TODO", "IN_PROGRESS", "COMPLETED"]).optional(),
    priority: z.enum(["LOW", "MEDIUM", "HIGH"]).optional(),
    dueAt: z
      .string()
      .datetime({ message: "dueAt must be a valid ISO 8601 datetime string" })
      .optional()
      .nullable(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field must be provided for update",
  });

export type UpdateTaskInput = z.infer<typeof updateTaskSchema>;

export const listTasksQuerySchema = z
  .object({
    search: z.string().trim().optional(),
    status: z.enum(["TODO", "IN_PROGRESS", "COMPLETED"]).optional(),
    priority: z.enum(["LOW", "MEDIUM", "HIGH"]).optional(),
    page: z.coerce
      .number()
      .int("page must be an integer")
      .min(1, "page must be greater than or equal to 1")
      .default(1),
    limit: z.coerce
      .number()
      .int("limit must be an integer")
      .min(1, "limit must be greater than or equal to 1")
      .max(100, "limit must not exceed 100")
      .default(10),
    sortBy: z
      .enum(["createdAt", "dueAt", "title", "priority"])
      .default("createdAt"),
    sortOrder: z.enum(["asc", "desc"]).default("desc"),
    dueDateFilter: z.enum(["overdue", "upcoming", "today"]).optional(),
    dueFrom: z
      .string()
      .datetime({ message: "dueFrom must be a valid ISO 8601 datetime string" })
      .optional(),
    dueTo: z
      .string()
      .datetime({ message: "dueTo must be a valid ISO 8601 datetime string" })
      .optional(),
  })
  .strict()
  .refine(
    (data) => !(data.dueDateFilter && (data.dueFrom || data.dueTo)),
    {
      message: "Cannot combine dueDateFilter with dueFrom or dueTo",
      path: ["dueDateFilter"],
    }
  )
  .refine(
    (data) =>
      !(data.dueFrom && data.dueTo && new Date(data.dueFrom) > new Date(data.dueTo)),
    {
      message: "dueFrom cannot be after dueTo",
      path: ["dueFrom"],
    }
  );

export type ListTasksQueryInput = z.infer<typeof listTasksQuerySchema>;
