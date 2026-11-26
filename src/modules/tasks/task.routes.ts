import { Router } from "express";
import { authenticate } from "../../middleware/authenticate.js";
import {
  validateBody,
  validateParams,
  validateQuery,
} from "../../middleware/validate.js";
import {
  createTaskSchema,
  taskIdParamSchema,
  updateTaskSchema,
  listTasksQuerySchema,
} from "./task.schema.js";
import * as taskController from "./task.controller.js";

const router = Router();

router.post(
  "/",
  authenticate,
  validateBody(createTaskSchema),
  taskController.createTask
);

router.get(
  "/",
  authenticate,
  validateQuery(listTasksQuerySchema),
  taskController.listTasks
);

router.get("/stats", authenticate, taskController.getStats);

router.get(
  "/:id",
  authenticate,
  validateParams(taskIdParamSchema),
  taskController.getTaskById
);

router.patch(
  "/:id",
  authenticate,
  validateParams(taskIdParamSchema),
  validateBody(updateTaskSchema),
  taskController.updateTask
);

router.delete(
  "/:id",
  authenticate,
  validateParams(taskIdParamSchema),
  taskController.deleteTask
);

export const taskRoutes = router;
