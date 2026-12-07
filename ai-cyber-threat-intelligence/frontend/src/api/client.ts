import axios from 'axios';
export const api=axios.create({baseURL:import.meta.env.VITE_API_URL||'http://localhost:8000/api',timeout:30000});
api.interceptors.request.use(config=>{const token=localStorage.getItem('cti_token');if(token)config.headers.Authorization=`Bearer ${token}`;const uploadPath=config.url?.split('?')[0];if(uploadPath==='/events/upload'||uploadPath==='/datasets/upload')config.timeout=300000;if(config.url?.endsWith('/ai-summary'))config.timeout=125000;if(config.url==='/ai/chat')config.timeout=185000;return config;});
api.interceptors.response.use(r=>r,e=>{if(e.response?.status===401){localStorage.removeItem('cti_token');localStorage.removeItem('cti_user');if(location.pathname!=='/login')location.href='/login';}return Promise.reject(e);});
export function errorMessage(e:unknown){return (e as any)?.response?.data?.detail||(e as Error)?.message||'Request failed';}
