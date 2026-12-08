import api from './api';

export const authService = {
  async register(payload) {
    const { data } = await api.post('/auth/register', payload);
    return data;
  },
  async login(payload) {
    const { data } = await api.post('/auth/login', payload);
    return data;
  },
  async me() {
    const { data } = await api.get('/auth/me');
    return data;
  },
  async logout() {
    const { data } = await api.post('/auth/logout');
    return data;
  },
  async getProfile() {
    const { data } = await api.get('/user/profile');
    return data;
  },
  async updateProfile(payload) {
    const { data } = await api.put('/user/profile', payload);
    return data;
  },
};
