import api from './api';

export const reportService = {
  async getReport(scanId) {
    const { data } = await api.get(`/reports/${scanId}`);
    return data;
  },
  async downloadPdf(scanId, domain) {
    const response = await api.get(`/reports/${scanId}/pdf`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([response.data], { type: 'application/pdf' }));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `dns-shield-report-${domain || scanId}.pdf`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },
  async downloadCsv(scanId, domain) {
    const response = await api.get(`/reports/${scanId}/csv`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([response.data], { type: 'text/csv;charset=utf-8;' }));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `dns-shield-report-${domain || scanId}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },
};
