import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL,
  headers: { "Content-Type": "application/json" },
});

// Attach the access token saved by the login flow to every backend request.
api.interceptors.request.use((config) => {
  const token = localStorage.getItem("sb_access_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Auth
export const getMe = () => api.get("/auth/me");
export const createProfile = (data) => api.post("/auth/profile", data);
export const updateProfile = (data) => api.patch("/auth/profile", data);

// Relationships
export const getMyRelationship = () => api.get("/relationships/me");
export const createRelationship = (data) => api.post("/relationships", data);
export const createInvite = () => api.post("/relationships/me/invites");
export const acceptInvite = (invite_code) =>
  api.post("/relationships/invites/accept", { invite_code });
export const getPartner = () => api.get("/relationships/me/partner");

export default api;
