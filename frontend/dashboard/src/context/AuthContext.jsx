import React, { createContext, useState, useEffect, useContext, useCallback, useRef, useMemo } from 'react';
import axios from 'axios';
import { io } from 'socket.io-client';

const AuthContext = createContext(null);

// 1. Check Vite env, 2. Check Next/Vercel env, 3. Fallback to Production Railway
const API_URL = import.meta.env.VITE_API_URL || 
                import.meta.env.NEXT_PUBLIC_API_URL || 
                'https://apigateway-production-10f1.up.railway.app/api';

const WS_URL = import.meta.env.VITE_WS_URL || 
               import.meta.env.NEXT_PUBLIC_WS_URL || 
               'https://apigateway-production-10f1.up.railway.app';

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [socket, setSocket] = useState(null);
  const socketRef = useRef(null);

  const api = useMemo(() => axios.create({
    baseURL: API_URL,
    withCredentials: true,
  }), []);

  // Initialize Socket.IO when user is authenticated
  const initSocket = useCallback(() => {
    if (socketRef.current?.connected) return socketRef.current;

    const nextSocket = io(WS_URL, {
      withCredentials: true,
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionAttempts: 10,
      reconnectionDelay: 2000,
    });

    nextSocket.on('connect', () => {
      console.log('[Socket.IO] Connected');
    });

    nextSocket.on('connect_error', (err) => {
      console.warn('[Socket.IO] Connection error:', err.message);
    });

    socketRef.current = nextSocket;
    setSocket(nextSocket);
    return nextSocket;
  }, []);

  const disconnectSocket = useCallback(() => {
    if (socketRef.current) {
      socketRef.current.disconnect();
      socketRef.current = null;
      setSocket(null);
    }
  }, []);

  const verifySession = useCallback(async () => {
    try {
      const response = await api.get('/auth/me');
      setUser(response.data.user);
      initSocket();
      return true;
    } catch (err) {
      console.error('[Auth] Token verification failed:', err.message);
      setUser(null);
      return false;
    }
  }, [api, initSocket]);

  useEffect(() => {
    const init = async () => {
      await verifySession();
      setLoading(false);
    };
    init();

    return () => disconnectSocket();
  }, [verifySession, disconnectSocket]);

  const handleOAuthCallback = useCallback(async () => {
    const success = await verifySession();
    if (!success) setError('Failed to verify OAuth token');
    return success;
  }, [verifySession]);

  const loginDemo = useCallback(async () => {
    try {
      setError(null);
      const response = await api.post('/auth/demo');
      const { user: userData } = response.data;
      setUser(userData);
      initSocket();
      return true;
    } catch (err) {
      console.error('[Auth] Demo login failed:', err.message);
      setError('Demo login failed. Is the API server running?');
      return false;
    }
  }, [api, initSocket]);

  const loginGithub = useCallback(() => {
    window.location.href = `${API_URL}/auth/github`;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } catch (err) {
      console.warn('[Auth] Server logout failed; clearing local session state.', err.message);
    }
    disconnectSocket();
    setUser(null);
  }, [api, disconnectSocket]);

  const value = {
    user,
    loading,
    error,
    setError,
    loginDemo,
    loginGithub,
    logout,
    handleOAuthCallback,
    api,
    socket,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
