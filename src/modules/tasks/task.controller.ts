import type { Request, Response, NextFunction } from "express";
import * as taskService from "./task.service.js";
import { HttpError } from "../../middleware/error-handler.js";

export async function createTask(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const task = await taskService.createTask(req.user.id, req.body);
    res.status(201).json({
      success: true,
      data: { task },
    });
  } catch (error) {
    next(error);
  }
}

export async function listTasks(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const data = await taskService.listTasks(
      req.user.id,
      req.query as unknown as taskService.ListTasksQueryInput
    );
    res.status(200).json({
      success: true,
      data,
    });
  } catch (error) {
    next(error);
  }
}

export async function getTaskById(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const taskId = req.params.id as string;
    const task = await taskService.getTaskById(taskId, req.user.id);
    res.status(200).json({
      success: true,
      data: { task },
    });
  } catch (error) {
    next(error);
  }
}

export async function updateTask(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const taskId = req.params.id as string;
    const task = await taskService.updateTask(
      taskId,
      req.user.id,
      req.body
    );
    res.status(200).json({
      success: true,
      data: { task },
    });
  } catch (error) {
    next(error);
  }
}

export async function deleteTask(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const taskId = req.params.id as string;
    await taskService.deleteTask(taskId, req.user.id);
    res.status(200).json({
      success: true,
      message: "Task deleted successfully",
    });
  } catch (error) {
    next(error);
  }
}

export async function getStats(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }

    const stats = await taskService.getStats(req.user.id);
    res.status(200).json({
      success: true,
      data: stats,
    });
  } catch (error) {
    next(error);
  }
}

