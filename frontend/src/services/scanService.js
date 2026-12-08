import api from './api';

export const scanService = {
  async startScan({ domain, dkim_selector, authorized = true }) {
    const { data } = await api.post('/scans', {
      domain,
      dkim_selector: dkim_selector || null,
      authorized,
    });
    return data;
  },
  async listScans(params = {}) {
    const { data } = await api.get('/scans', { params });
    return data;
  },
  async getScan(scanId) {
    const { data } = await api.get(`/scans/${scanId}`);
    return data;
  },
  async getScanRecords(scanId, recordType) {
    const { data } = await api.get(`/scans/${scanId}/records`, {
      params: recordType ? { record_type: recordType } : {},
    });
    return data;
  },
  async getScanFindings(scanId, severity) {
    const { data } = await api.get(`/scans/${scanId}/findings`, {
      params: severity ? { severity } : {},
    });
    return data;
  },
  async deleteScan(scanId) {
    const { data } = await api.delete(`/scans/${scanId}`);
    return data;
  },
  async getDashboardStats() {
    const { data } = await api.get('/dashboard/stats');
    return data;
  },
  async getRecentScans(limit = 8) {
    const { data } = await api.get('/dashboard/recent-scans', { params: { limit } });
    return data;
  },
  async getFindingsSummary(limit = 10) {
    const { data } = await api.get('/dashboard/findings-summary', { params: { limit } });
    return data;
  },
  async listFindings(params = {}) {
    const { data } = await api.get('/findings', { params });
    return data;
  },
  async compareDomains(domains) {
    const { data } = await api.post('/compare', { domains });
    return data;
  },
};
