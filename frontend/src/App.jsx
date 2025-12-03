import React, { useState, useEffect } from 'react';
import './App.css';
import * as Crypto from './utils/crypto';
import * as API from './api/client';

export default function App() {
  const [page, setPage] = useState('login'); // 'login' or 'dashboard'
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // --- SECRETS (These stay in memory only) ---
  const [dek, setDek] = useState(null); // The unlocked key
  const [clips, setClips] = useState([]);
  const [newClip, setNewClip] = useState('');

  // --- HANDLERS ---

  const handleRegister = async () => {
    if (!username || !password) {
      setError("Please enter a username and password.");
      return;
    }
    setLoading(true); setError('');
    
    try {
      // 1. Generate keys locally
      const salt = Crypto.generateSalt();
      // This is CPU intensive (PBKDF2)
      const kek = await Crypto.deriveKEK(password, salt);
      const authToken = await Crypto.createAuthToken(kek);
      
      const rawDek = await Crypto.generateDEK();
      const wrappedDek = await Crypto.wrapDEK(kek, rawDek);

      // 2. Send only encrypted/public data to server
      // We JSON.stringify the wrapped DEK object to store it as a string
      await API.register({
        username,
        salt,
        auth_verifier: authToken,
        encrypted_dek: JSON.stringify(wrappedDek)
      });
      
      alert("Registration Successful! Please Login.");
    } catch (err) {
      setError("Registration Failed: " + (err.response?.data?.detail || err.message));
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async () => {
    if (!username || !password) {
      setError("Please enter credentials.");
      return;
    }
    setLoading(true); setError('');

    try {
      // 1. Get Salt from Server
      const saltRes = await API.getSalt(username);
      
      // 2. Derive KEK (CPU Intensive)
      const kek = await Crypto.deriveKEK(password, saltRes.data.salt);
      const authToken = await Crypto.createAuthToken(kek);

      // 3. Authenticate
      const loginRes = await API.login({ username, auth_token: authToken });
      
      // 4. Unlock (Unwrap) the Vault
      // The server sent us the encrypted key. We use our derived KEK to unlock it.
      const vault = JSON.parse(loginRes.data.encrypted_dek);
      const unlockedDek = await Crypto.unwrapDEK(kek, vault.encrypted_dek, vault.iv);
      
      // Success! We have the key in memory.
      setDek(unlockedDek);
      setPage('dashboard');
      loadClips(unlockedDek); // Load data immediately
    } catch (err) {
      setError("Login Failed. Wrong password or user not found.");
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const loadClips = async (activeDek) => {
    try {
      const res = await API.getItems(username);
      // Decrypt every item locally
      const decrypted = await Promise.all(res.data.map(async (item) => {
        const plain = await Crypto.decryptItem(activeDek, item.iv, item.content);
        return { ...item, plainText: plain };
      }));
      setClips(decrypted);
    } catch (err) {
      console.error(err);
    }
  };

  const addClip = async () => {
    if (!newClip) return;
    try {
      // Encrypt locally before sending
      const encrypted = await Crypto.encryptItem(dek, newClip);
      await API.saveItem(username, encrypted);
      
      setNewClip('');
      loadClips(dek); // Refresh list
    } catch (err) {
      alert("Failed to save clip");
    }
  };

  const handleLogout = () => {
    // Refreshing the page clears the Memory, thus destroying the Key (DEK).
    window.location.reload();
  };

  // --- RENDER ---

  return (
    <div className="container">
      <h1>🔐 Zero-Knowledge Clipboard</h1>

      {page === 'login' ? (
        <div className="card">
          <h2>Secure Login</h2>
          <div className="input-group">
            <input 
              placeholder="Username" 
              value={username} 
              onChange={e => setUsername(e.target.value)} 
            />
          </div>
          <div className="input-group">
            <input 
              type="password" 
              placeholder="Master Password" 
              value={password} 
              onChange={e => setPassword(e.target.value)} 
            />
          </div>
          
          {error && <div className="error">{error}</div>}
          
          <button className="btn" onClick={handleLogin} disabled={loading}>
            {loading ? "Decrypting Vault..." : "Unlock Vault"}
          </button>
          
          <button className="btn btn-secondary" onClick={handleRegister} disabled={loading}>
            Create New Account
          </button>
        </div>
      ) : (
        <div className="dashboard">
          <div className="card">
            <h2>Your Secure Clips</h2>
            <div className="input-group" style={{display: 'flex', gap: '10px'}}>
              <input 
                value={newClip} 
                onChange={e => setNewClip(e.target.value)} 
                placeholder="Type secret text..." 
                onKeyDown={e => e.key === 'Enter' && addClip()}
              />
              <button className="btn" style={{width: '120px', margin: 0}} onClick={addClip}>
                Encrypt
              </button>
            </div>

            <div className="clip-list">
              {clips.map(clip => (
                <div key={clip.id} className="clip-item">
                  {clip.plainText}
                </div>
              ))}
              {clips.length === 0 && (
                <p style={{textAlign: 'center', color: '#94a3b8'}}>
                  No clips found in vault.
                </p>
              )}
            </div>
            
            <button className="btn btn-secondary" style={{marginTop: '2rem'}} onClick={handleLogout}>
              Lock Vault (Logout)
            </button>
          </div>
        </div>
      )}
    </div>
  );
}