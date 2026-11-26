import * as taskRepository from "./task.repository.js";
import type {
  CreateTaskInput,
  UpdateTaskInput,
  ListTasksQueryInput,
} from "./task.schema.js";
import { HttpError } from "../../middleware/error-handler.js";
import { Prisma } from "../../generated/prisma/client.js";

export type { ListTasksQueryInput };

export async function createTask(userId: string, input: CreateTaskInput) {
  const dueAt = input.dueAt ? new Date(input.dueAt) : null;
  const description = input.description ? input.description.trim() : null;

  return taskRepository.createTask({
    title: input.title,
    description: description || null,
    status: input.status,
    priority: input.priority,
    dueAt,
    userId,
  });
}

export async function listTasks(userId: string, query: ListTasksQueryInput) {
  const where: Prisma.TaskWhereInput = {};

  if (query.status) {
    where.status = query.status;
  }

  if (query.priority) {
    where.priority = query.priority;
  }

  if (query.search) {
    where.OR = [
      { title: { contains: query.search, mode: "insensitive" } },
      { description: { contains: query.search, mode: "insensitive" } },
    ];
  }

  const now = new Date();

  if (query.dueDateFilter) {
    if (query.dueDateFilter === "overdue") {
      where.dueAt = { lt: now };
      if (!where.status) {
        where.status = { not: "COMPLETED" };
      }
    } else if (query.dueDateFilter === "upcoming") {
      where.dueAt = { gte: now };
    } else if (query.dueDateFilter === "today") {
      const startOfTodayUtc = new Date(
        Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0, 0)
      );
      const endOfTodayUtc = new Date(
        Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 59, 999)
      );
      where.dueAt = {
        gte: startOfTodayUtc,
        lte: endOfTodayUtc,
      };
    }
  } else if (query.dueFrom || query.dueTo) {
    const dueAtFilter: Prisma.DateTimeNullableFilter = {};
    if (query.dueFrom) {
      dueAtFilter.gte = new Date(query.dueFrom);
    }
    if (query.dueTo) {
      dueAtFilter.lte = new Date(query.dueTo);
    }
    where.dueAt = dueAtFilter;
  }

  let orderBy: Prisma.TaskOrderByWithRelationInput;
  if (query.sortBy === "dueAt") {
    orderBy = {
      dueAt: {
        sort: query.sortOrder,
        nulls: "last",
      },
    };
  } else if (query.sortBy === "title") {
    orderBy = { title: query.sortOrder };
  } else if (query.sortBy === "priority") {
    orderBy = { priority: query.sortOrder };
  } else {
    orderBy = { createdAt: query.sortOrder };
  }

  const skip = (query.page - 1) * query.limit;
  const take = query.limit;

  const { tasks, total } = await taskRepository.findTasksAndCount(userId, {
    where,
    orderBy,
    skip,
    take,
  });

  const totalPages = total === 0 ? 0 : Math.ceil(total / query.limit);
  const hasNextPage = query.page < totalPages;
  const hasPreviousPage = query.page > 1 && total > 0;

  const pagination = {
    total,
    page: query.page,
    limit: query.limit,
    totalPages,
    hasNextPage,
    hasPreviousPage,
  };

  return {
    tasks,
    pagination,
    ...pagination,
  };
}

export async function getTaskById(taskId: string, userId: string) {
  const task = await taskRepository.findTaskByIdAndUserId(taskId, userId);
  if (!task) {
    throw new HttpError("Task not found", 404);
  }
  return task;
}

export async function updateTask(
  taskId: string,
  userId: string,
  input: UpdateTaskInput
) {
  const existing = await taskRepository.findTaskByIdAndUserId(taskId, userId);
  if (!existing) {
    throw new HttpError("Task not found", 404);
  }

  let completedAt: Date | null | undefined = undefined;
  if (input.status !== undefined) {
    if (input.status === "COMPLETED") {
      if (existing.status !== "COMPLETED") {
        completedAt = new Date();
      }
    } else {
      if (existing.status === "COMPLETED" || existing.completedAt !== null) {
        completedAt = null;
      }
    }
  }

  const updatedTask = await taskRepository.updateTaskByIdAndUserId(
    taskId,
    userId,
    {
      title: input.title,
      description:
        input.description !== undefined
          ? input.description
            ? input.description.trim()
            : null
          : undefined,
      status: input.status,
      priority: input.priority,
      dueAt:
        input.dueAt !== undefined
          ? input.dueAt
            ? new Date(input.dueAt)
            : null
          : undefined,
      completedAt,
    }
  );

  if (!updatedTask) {
    throw new HttpError("Task not found", 404);
  }

  return updatedTask;
}

export async function deleteTask(taskId: string, userId: string): Promise<void> {
  const deleted = await taskRepository.deleteTaskByIdAndUserId(taskId, userId);
  if (!deleted) {
    throw new HttpError("Task not found", 404);
  }
}

export async function getStats(userId: string) {
  const counts = await taskRepository.getTaskStats(userId);
  const completionPercentage =
    counts.totalTasks === 0
      ? 0
      : Number(((counts.completedTasks / counts.totalTasks) * 100).toFixed(2));

  return {
    ...counts,
    completionPercentage,
  };
}

