import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { app } from "../src/app.js";
import { prisma } from "../src/lib/prisma.js";
import { setTransporter } from "../src/lib/mailer.js";
import { resetAllRateLimiters } from "../src/middleware/rate-limiter.js";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

async function runTests(): Promise<void> {
  logLine("=== TaskFlow Milestone 5.2 Task, Dashboard & Health Integration Tests ===");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];

  setTransporter({
    sendMail: async (mailOptions: any) => ({
      messageId: `mock-task-${Date.now()}`,
      accepted: [mailOptions.to],
      rejected: [],
    }),
  } as any);
  resetAllRateLimiters();

  async function apiJson(path: string, init?: RequestInit) {
    const res = await fetch(`${baseUrl}${path}`, init);
    const body = await res.json();
    return { status: res.status, body };
  }

  try {
    // 1. Health endpoints
    logLine("\n[1] Testing /api/v1/health and /api/v1/health/db...");
    const health = await apiJson("/api/v1/health");
    assert.equal(health.status, 200);
    assert.equal(health.body.success, true);

    const healthDb = await apiJson("/api/v1/health/db");
    assert.equal(healthDb.status, 200);
    assert.equal(healthDb.body.database, "connected");
    logLine("  ✓ Health endpoints returned 200 and DB connected.");

    // Register & login user
    const email = `tasks-test-${Date.now()}@example.com`;
    const password = "TaskStrongPassword123!";
    const reg = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Task Tester", email, password }),
    });
    assert.equal(reg.status, 201);
    createdUserIds.push(reg.body.data.user.id);

    const login = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(login.status, 200);
    const authHeaders = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.data.accessToken}`,
    };

    // 2. Empty-state list & stats
    logLine("\n[2] Testing empty-state task list and dashboard stats...");
    const emptyList = await apiJson("/api/v1/tasks", { headers: authHeaders });
    assert.equal(emptyList.status, 200);
    assert.deepEqual(emptyList.body.data.tasks, []);
    assert.equal(emptyList.body.data.pagination.total, 0);
    assert.equal(emptyList.body.data.pagination.totalPages, 0);
    assert.equal(emptyList.body.data.pagination.hasNextPage, false);
    assert.equal(emptyList.body.data.pagination.hasPreviousPage, false);

    const emptyStats = await apiJson("/api/v1/tasks/stats", { headers: authHeaders });
    assert.equal(emptyStats.status, 200);
    assert.deepEqual(emptyStats.body.data, {
      totalTasks: 0,
      completedTasks: 0,
      pendingTasks: 0,
      inProgressTasks: 0,
      overdueTasks: 0,
      completionPercentage: 0,
    });
    logLine("  ✓ Empty-state list and dashboard stats verified.");

    // 3. Create, get, update (completedAt lifecycle), and delete
    logLine("\n[3] Testing task CRUD and completedAt lifecycle...");
    const now = new Date();
    const pastIso = new Date(now.getTime() - 2 * 24 * 60 * 60 * 1000).toISOString();
    const futureIso = new Date(now.getTime() + 2 * 24 * 60 * 60 * 1000).toISOString();
    const todayIso = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 23, 59, 0, 0)
    ).toISOString();

    const t1 = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        title: "Alpha Overdue Task",
        description: "Urgent bugfix needed",
        priority: "HIGH",
        status: "TODO",
        dueAt: pastIso,
      }),
    });
    assert.equal(t1.status, 201);
    const t1Id: string = t1.body.data.task.id;
    assert.equal(t1.body.data.task.completedAt, null);

    const t2 = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        title: "Beta Upcoming Task",
        description: "Plan sprint",
        priority: "MEDIUM",
        status: "IN_PROGRESS",
        dueAt: futureIso,
      }),
    });
    assert.equal(t2.status, 201);

    const t3 = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        title: "Gamma Today Task",
        priority: "LOW",
        status: "TODO",
        dueAt: todayIso,
      }),
    });
    assert.equal(t3.status, 201);

    const t4 = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        title: "Delta No Due Date",
        priority: "LOW",
      }),
    });
    assert.equal(t4.status, 201);
    const t4Id: string = t4.body.data.task.id;

    const getT1 = await apiJson(`/api/v1/tasks/${t1Id}`, { headers: authHeaders });
    assert.equal(getT1.status, 200);
    assert.equal(getT1.body.data.task.title, "Alpha Overdue Task");

    // Transition to COMPLETED sets completedAt; reverting clears completedAt
    const completeT4 = await apiJson(`/api/v1/tasks/${t4Id}`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ status: "COMPLETED" }),
    });
    assert.equal(completeT4.status, 200);
    assert.ok(completeT4.body.data.task.completedAt !== null);

    const reopenT4 = await apiJson(`/api/v1/tasks/${t4Id}`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ status: "TODO" }),
    });
    assert.equal(reopenT4.status, 200);
    assert.equal(reopenT4.body.data.task.completedAt, null);

    // Complete again for stats test
    await apiJson(`/api/v1/tasks/${t4Id}`, {
      method: "PATCH",
      headers: authHeaders,
      body: JSON.stringify({ status: "COMPLETED" }),
    });
    logLine("  ✓ Task CRUD and completedAt transitions verified.");

    // 4. Search, filter, sort (dueAt nulls last), pagination, and stats
    logLine("\n[4] Testing search, filters, sorting, pagination, and stats...");
    const searchRes = await apiJson("/api/v1/tasks?search=bugfix", { headers: authHeaders });
    assert.equal(searchRes.status, 200);
    assert.equal(searchRes.body.data.tasks.length, 1);
    assert.equal(searchRes.body.data.tasks[0].id, t1Id);

    const overdueRes = await apiJson("/api/v1/tasks?dueDateFilter=overdue", { headers: authHeaders });
    assert.equal(overdueRes.status, 200);
    assert.equal(overdueRes.body.data.tasks.length, 1);
    assert.equal(overdueRes.body.data.tasks[0].id, t1Id);

    const upcomingRes = await apiJson("/api/v1/tasks?dueDateFilter=upcoming", { headers: authHeaders });
    assert.equal(upcomingRes.status, 200);
    assert.equal(upcomingRes.body.data.tasks.length, 2);

    const todayRes = await apiJson("/api/v1/tasks?dueDateFilter=today", { headers: authHeaders });
    assert.equal(todayRes.status, 200);
    assert.ok(todayRes.body.data.tasks.length >= 1);

    const sortDueRes = await apiJson("/api/v1/tasks?sortBy=dueAt&sortOrder=asc", {
      headers: authHeaders,
    });
    assert.equal(sortDueRes.status, 200);
    assert.equal(sortDueRes.body.data.tasks.length, 4);
    // Task with null dueAt must appear last
    assert.equal(sortDueRes.body.data.tasks[3].id, t4Id);

    const page1 = await apiJson("/api/v1/tasks?page=1&limit=2&sortBy=title&sortOrder=asc", {
      headers: authHeaders,
    });
    assert.equal(page1.status, 200);
    assert.equal(page1.body.data.tasks.length, 2);
    assert.equal(page1.body.data.pagination.total, 4);
    assert.equal(page1.body.data.pagination.totalPages, 2);
    assert.equal(page1.body.data.pagination.hasNextPage, true);
    assert.equal(page1.body.data.pagination.hasPreviousPage, false);

    const stats = await apiJson("/api/v1/tasks/stats", { headers: authHeaders });
    assert.equal(stats.status, 200);
    assert.deepEqual(stats.body.data, {
      totalTasks: 4,
      completedTasks: 1,
      pendingTasks: 2,
      inProgressTasks: 1,
      overdueTasks: 1,
      completionPercentage: 25,
    });
    logLine("  ✓ Search, filters, sorting, pagination, and dashboard stats verified.");

    // 5. Invalid query & param validation + delete
    logLine("\n[5] Testing invalid query params, non-UUID params, and task deletion...");
    const unknownParam = await apiJson("/api/v1/tasks?unexpected=1", { headers: authHeaders });
    assert.equal(unknownParam.status, 400);

    const conflictingDates = await apiJson(
      `/api/v1/tasks?dueDateFilter=today&dueFrom=${encodeURIComponent(pastIso)}`,
      { headers: authHeaders }
    );
    assert.equal(conflictingDates.status, 400);

    const reversedDates = await apiJson(
      `/api/v1/tasks?dueFrom=${encodeURIComponent(futureIso)}&dueTo=${encodeURIComponent(pastIso)}`,
      { headers: authHeaders }
    );
    assert.equal(reversedDates.status, 400);

    const badId = await apiJson("/api/v1/tasks/not-a-uuid", { headers: authHeaders });
    assert.equal(badId.status, 400);

    const del = await apiJson(`/api/v1/tasks/${t4Id}`, {
      method: "DELETE",
      headers: authHeaders,
    });
    assert.equal(del.status, 200);

    const afterDel = await apiJson(`/api/v1/tasks/${t4Id}`, { headers: authHeaders });
    assert.equal(afterDel.status, 404);
    logLine("  ✓ Invalid queries, invalid UUIDs, and task deletion verified.");

    logLine("\n=======================================================================");
    logLine("ALL TESTS PASSED SUCCESSFULLY! Milestone 5.2 Tasks & Health Verified.");
    logLine("=======================================================================");
  } finally {
    setTransporter(null);
    resetAllRateLimiters();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const id of createdUserIds) {
      await prisma.user.delete({ where: { id } }).catch(() => {});
    }
    await prisma.$disconnect();
  }
}

runTests().catch((err) => {
  process.stderr.write(`Test execution failed: ${String(err)}\n`);
  process.exit(1);
});
