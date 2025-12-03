import axios from 'axios';

// Ensure this matches your running Python server URL
const API_URL = 'http://localhost:8000';

const api = axios.create({
    baseURL: API_URL,
    headers: { 'Content-Type': 'application/json' }
});

// 1. Register User (Send Salt + Encrypted DEK + AuthVerifier)
export const register = (data) => api.post('/register', data);

// 2. Get Salt (Step 1 of Login)
export const getSalt = (username) => api.get(`/salt/${username}`);

// 3. Login (Step 2 of Login: Send AuthToken, get Encrypted DEK)
export const login = (data) => api.post('/login', data);

// 4. Save Clipboard Item (Send Encrypted Content)
export const saveItem = (username, data) => api.post(`/items?username=${username}`, data);

// 5. Get Clipboard Items (Get Encrypted Blobs)
export const getItems = (username) => api.get(`/items/${username}`);