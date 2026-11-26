import { prisma } from "../../lib/prisma.js";
import { Prisma } from "../../generated/prisma/client.js";
import type { TaskStatus, TaskPriority } from "../../generated/prisma/client.js";

export interface CreateTaskData {
  title: string;
  description?: string | null;
  status: TaskStatus;
  priority: TaskPriority;
  dueAt?: Date | null;
  userId: string;
}

export interface UpdateTaskData {
  title?: string;
  description?: string | null;
  status?: TaskStatus;
  priority?: TaskPriority;
  dueAt?: Date | null;
  completedAt?: Date | null;
}

export interface FindTasksOptions {
  where: Prisma.TaskWhereInput;
  orderBy: Prisma.TaskOrderByWithRelationInput;
  skip: number;
  take: number;
}

const taskSelect = {
  id: true,
  title: true,
  description: true,
  status: true,
  priority: true,
  dueAt: true,
  completedAt: true,
  createdAt: true,
  updatedAt: true,
};

export async function createTask(data: CreateTaskData) {
  return prisma.task.create({
    data: {
      title: data.title,
      description: data.description,
      status: data.status,
      priority: data.priority,
      dueAt: data.dueAt,
      userId: data.userId,
    },
    select: taskSelect,
  });
}

export async function findTasksAndCount(
  userId: string,
  options: FindTasksOptions
) {
  const where: Prisma.TaskWhereInput = {
    ...options.where,
    userId,
  };

  const [tasks, total] = await prisma.$transaction([
    prisma.task.findMany({
      where,
      orderBy: options.orderBy,
      skip: options.skip,
      take: options.take,
      select: taskSelect,
    }),
    prisma.task.count({ where }),
  ]);

  return { tasks, total };
}

export async function findTaskByIdAndUserId(id: string, userId: string) {
  return prisma.task.findFirst({
    where: {
      id,
      userId,
    },
    select: taskSelect,
  });
}

export async function updateTaskByIdAndUserId(
  id: string,
  userId: string,
  data: UpdateTaskData
) {
  const result = await prisma.task.updateMany({
    where: {
      id,
      userId,
    },
    data,
  });

  if (result.count === 0) {
    return null;
  }

  return findTaskByIdAndUserId(id, userId);
}

export async function deleteTaskByIdAndUserId(
  id: string,
  userId: string
): Promise<boolean> {
  const result = await prisma.task.deleteMany({
    where: {
      id,
      userId,
    },
  });

  return result.count > 0;
}

export async function getTaskStats(userId: string, now: Date = new Date()) {
  const [totalTasks, completedTasks, pendingTasks, inProgressTasks, overdueTasks] =
    await prisma.$transaction([
      prisma.task.count({ where: { userId } }),
      prisma.task.count({ where: { userId, status: "COMPLETED" } }),
      prisma.task.count({ where: { userId, status: "TODO" } }),
      prisma.task.count({ where: { userId, status: "IN_PROGRESS" } }),
      prisma.task.count({
        where: {
          userId,
          dueAt: { lt: now },
          status: { not: "COMPLETED" },
        },
      }),
    ]);

  return {
    totalTasks,
    completedTasks,
    pendingTasks,
    inProgressTasks,
    overdueTasks,
  };
}

