import React, { useState, useEffect, useCallback } from 'react';
import './App.css';
import * as Crypto from './utils/crypto';
import axios from 'axios';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

// Auto-lock set to exactly 1 minute
const IDLE_TIMEOUT = 60 * 1000; 

// --- TOAST COMPONENT ---
const Toast = ({ message, type, onClose }) => {
  useEffect(() => {
    const timer = setTimeout(onClose, 3000);
    return () => clearTimeout(timer);
  }, [onClose]);

  const icons = { success: '✅', error: '❌', info: 'ℹ️', lock: '🔒' };

  return (
    <div className="toast">
      <span>{icons[type]}</span>
      <span>{message}</span>
    </div>
  );
};

export default function App() {
  const [page, setPage] = useState('login'); 
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [toast, setToast] = useState(null); 

  // Secrets
  const [dek, setDek] = useState(null);
  const [clips, setClips] = useState([]);
  const [newClip, setNewClip] = useState('');
  
  // Shared View
  const [sharedContent, setSharedContent] = useState(null);

  const showToast = (message, type = 'success') => setToast({ message, type });

  // --- 1. MAGIC LINK CHECK ---
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const shareId = params.get('share_id');
    const fragment = window.location.hash.substring(1); 
    if (shareId && fragment) {
      setPage('shared_view');
      fetchSharedClip(shareId, fragment);
    }
  }, []);

  const fetchSharedClip = async (id, key) => {
    setLoading(true);
    try {
      const res = await axios.get(`${API_URL}/share/${id}`);
      const decrypted = await Crypto.decryptShare(key, res.data.encrypted_content);
      if (decrypted) setSharedContent(decrypted);
      else setError("Failed to decrypt.");
    } catch (err) {
      setError(err.response?.status === 410 ? "🔥 Link expired." : "Link not found.");
    } finally { setLoading(false); }
  };

  // --- 2. SHARING ---
  const handleShare = async (text) => {
    const mins = prompt("Minutes until self-destruct?", "60");
    if (!mins) return;
    try {
      const shareKey = await Crypto.generateShareKey();
      const encryptedBlob = await Crypto.encryptForShare(shareKey, text);
      const res = await axios.post(`${API_URL}/share`, {
        encrypted_content: encryptedBlob,
        expiration_minutes: parseInt(mins)
      });
      const shareUrl = `${window.location.origin}/?share_id=${res.data.share_id}#${shareKey}`;
      await navigator.clipboard.writeText(shareUrl);
      showToast(`Link created! Expires in ${mins}m`, 'success');
    } catch (err) { showToast("Failed to share", 'error'); }
  };

  // --- 3. AUTO-LOCK (Updated) ---
  const lockVault = useCallback((manual = false) => {
    setDek((currentDek) => {
      // Only act if we are currently unlocked
      if (currentDek) {
        setClips([]); 
        setPage('login'); 
        setPassword('');
        
        // Only show toast if it was AUTOMATIC (not manual)
        if (manual !== true) {
            showToast("Vault locked due to inactivity", 'lock');
        }
        return null;
      }
      return currentDek;
    });
  }, []);

  useEffect(() => {
    if (!dek) return; 

    let timeoutId;
    const resetTimer = () => {
      if (timeoutId) clearTimeout(timeoutId);
      // When timer fires, we call lockVault() with no arguments (manual = false)
      timeoutId = setTimeout(() => lockVault(false), IDLE_TIMEOUT);
    };

    window.addEventListener('mousemove', resetTimer);
    window.addEventListener('keydown', resetTimer);
    window.addEventListener('click', resetTimer);
    
    resetTimer(); 

    return () => {
      if (timeoutId) clearTimeout(timeoutId);
      window.removeEventListener('mousemove', resetTimer);
      window.removeEventListener('keydown', resetTimer);
      window.removeEventListener('click', resetTimer);
    };
  }, [dek, lockVault]);

  // --- 4. AUTH ---
  const handleRegister = async () => {
    if (!username || !password) return setError("Enter credentials");
    setLoading(true); setError('');
    try {
      const salt = Crypto.generateSalt();
      const kek = await Crypto.deriveKEK(password, salt);
      const authToken = await Crypto.createAuthToken(kek);
      const rawDek = await Crypto.generateDEK();
      const wrappedDek = await Crypto.wrapDEK(kek, rawDek);
      await axios.post(`${API_URL}/register`, {
        username, salt, auth_verifier: authToken, encrypted_dek: JSON.stringify(wrappedDek)
      });
      showToast("Account created! Please login.", 'success');
      setUsername(''); setPassword('');
    } catch (err) { setError("Registration Failed"); }
    setLoading(false);
  };

  const handleLogin = async () => {
    if (!username || !password) return setError("Enter credentials");
    setLoading(true); setError('');
    try {
      const saltRes = await axios.get(`${API_URL}/salt/${username}`);
      const kek = await Crypto.deriveKEK(password, saltRes.data.salt);
      const authToken = await Crypto.createAuthToken(kek);
      const loginRes = await axios.post(`${API_URL}/login`, { username, auth_token: authToken });
      const vault = JSON.parse(loginRes.data.encrypted_dek);
      const unlockedDek = await Crypto.unwrapDEK(kek, vault.encrypted_dek, vault.iv);
      setDek(unlockedDek);
      setPage('dashboard');
      loadClips(unlockedDek);
      setPassword('');
      showToast("Vault Unlocked", 'success');
    } catch (err) { setError("Login Failed"); console.error(err); }
    setLoading(false);
  };

  const loadClips = async (activeDek) => {
    try {
      const res = await axios.get(`${API_URL}/items/${username}`);
      const decrypted = await Promise.all(res.data.map(async (item) => {
        try {
          const plain = await Crypto.decryptItem(activeDek, item.iv, item.content);
          return { ...item, plainText: plain };
        } catch { return { ...item, plainText: "⚠️ Error" }; }
      }));
      setClips(decrypted);
    } catch (err) { console.error(err); }
  };

  const addClip = async () => {
    if (!newClip) return;
    try {
      const encrypted = await Crypto.encryptItem(dek, newClip);
      await axios.post(`${API_URL}/items?username=${username}`, encrypted);
      setNewClip('');
      loadClips(dek);
      showToast("Item Encrypted & Saved", 'success');
    } catch (err) { showToast("Failed to save", 'error'); }
  };

  // --- RENDER ---

  return (
    <div className="app-container">
      {toast && (
        <div className="toast-container">
          <Toast message={toast.message} type={toast.type} onClose={() => setToast(null)} />
        </div>
      )}

      {/* SHARED VIEW */}
      {page === 'shared_view' && (
        <div className="auth-container">
          <div className="card" style={{borderColor: 'var(--accent)', textAlign: 'center'}}>
            <h2 style={{color: 'var(--accent)', justifyContent: 'center'}}>✨ Shared Cipher Link</h2>
            {loading && <p>Decrypting secure link...</p>}
            {error && <div className="error-box">{error}</div>}
            {sharedContent && (
              <div className="clip-item" style={{justifyContent: 'center', margin: '2rem 0'}}>
                 <span style={{fontSize: '1.2rem', fontFamily: 'monospace'}}>{sharedContent}</span>
              </div>
            )}
            <button className="btn btn-secondary" onClick={() => window.location.href='/'}>
              Access CipherVault
            </button>
          </div>
        </div>
      )}

      {/* DASHBOARD VIEW */}
      {page === 'dashboard' && (
        <div className="dashboard">
          <header className="dashboard-header">
             <h1 style={{fontSize:'2rem', margin:0, background: 'linear-gradient(to right, #6366f1, #a855f7)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent'}}>CipherVault</h1>
             <div style={{display:'flex', gap:'15px', alignItems: 'center'}}>
                <div className="status-badge">Encrypted Connection</div>
                <span style={{fontSize: '0.8rem', color: '#ef4444'}}>Auto-locks in 1 min</span>
                {/* Manual Lock: Pass 'true' to silence the toast */}
                <button className="btn btn-secondary" style={{width:'auto', padding: '0.5rem 1rem'}} onClick={() => lockVault(true)}>
                  Lock 🔒
                </button>
             </div>
          </header>

          <div className="card">
             {/* INPUT BAR */}
             <div className="input-group" style={{display: 'flex', gap: '10px'}}>
              <input 
                value={newClip} 
                onChange={e => setNewClip(e.target.value)} 
                placeholder="Securely encrypt a note, password, or ID..." 
                onKeyDown={e => e.key === 'Enter' && addClip()}
              />
              <button className="btn btn-primary" style={{width: '120px'}} onClick={addClip}>
                Encrypt
              </button>
             </div>

             {/* CLIP LIST */}
             <div className="clip-list">
              {clips.map(clip => (
                <div key={clip.id} className="clip-item">
                  <div className="clip-content">{clip.plainText}</div>
                  <div className="clip-actions">
                    <button title="Share Link" onClick={() => handleShare(clip.plainText)}>🔗 Share</button>
                  </div>
                </div>
              ))}
              {clips.length === 0 && (
                <div style={{textAlign: 'center', padding: '2rem', color: 'var(--text-muted)'}}>
                  <p>Your vault is empty.</p>
                  <small>Add a secret above to encrypt it instantly.</small>
                </div>
              )}
             </div>
          </div>
        </div>
      )}

      {/* LOGIN VIEW */}
      {page === 'login' && (
        <div className="auth-container">
          <div className="card" style={{width: '100%', maxWidth: '400px', textAlign: 'center'}}>
            <h1 style={{marginBottom: '0.5rem', background: 'linear-gradient(to right, #6366f1, #a855f7)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent'}}>CipherVault</h1>
            <p style={{color: 'var(--text-muted)', marginBottom: '2rem'}}>Zero-Knowledge Encryption</p>
            
            <div className="input-group">
                <input placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} />
            </div>
            <div className="input-group">
                <input type="password" placeholder="Master Password" value={password} onChange={e => setPassword(e.target.value)} />
            </div>
            
            {error && <div className="error-box">{error}</div>}
            
            <div style={{display: 'flex', flexDirection: 'column', gap: '1rem'}}>
                <button className="btn btn-primary" onClick={handleLogin} disabled={loading}>
                    {loading ? "Decrypting..." : "Unlock Vault"}
                </button>
                <button className="btn btn-secondary" onClick={handleRegister} disabled={loading}>
                    Create New Account
                </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}