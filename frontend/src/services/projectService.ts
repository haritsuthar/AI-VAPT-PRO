import { apiFetch, exportUrl, executivePdfUrl } from "./api";
import type { ProjectDetail, ProjectSummaryRow } from "@/types/models";

export const projectService = {
  list(): Promise<ProjectSummaryRow[]> {
    return apiFetch<ProjectSummaryRow[]>("/api/projects");
  },

  get(id: string): Promise<ProjectDetail> {
    return apiFetch<ProjectDetail>(`/api/projects/${id}`);
  },

  rename(id: string, name: string): Promise<unknown> {
    return apiFetch(`/api/projects/${id}`, { method: "PATCH", body: JSON.stringify({ name }) });
  },

  remove(id: string): Promise<unknown> {
    return apiFetch(`/api/projects/${id}`, { method: "DELETE" });
  },

  exportUrl,
  executivePdfUrl,
};
