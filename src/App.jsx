import { useState } from 'react'
import './App.css'
import { aesProcess, toHex, FIXED_IV } from './aes.js'

// Map UI key length string to byte count
const KEY_LEN_MAP = { '128-bit': 16, '192-bit': 24, '256-bit': 32 };

function App() {
  // Input states
  const [inputText, setInputText] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [operation, setOperation] = useState('Encryption');
  const [aesMode, setAesMode] = useState('ECB');
  const [keyLength, setKeyLength] = useState('128-bit');

  // Output states
  const [finalResult, setFinalResult] = useState('');
  const [rawResult, setRawResult] = useState(null);
  const [step1, setStep1] = useState('');
  const [step2, setStep2] = useState('');
  const [step3, setStep3] = useState('');
  const [step4, setStep4] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const handleProcess = () => {
    setErrorMsg('');
    if (!inputText.trim()) { setErrorMsg('Please enter a message.'); return; }
    if (!secretKey.trim()) { setErrorMsg('Please enter a secret key.'); return; }

    const keyLen = KEY_LEN_MAP[keyLength];
    const { result, resultRaw, steps, error } = aesProcess(
      inputText, secretKey, operation, aesMode, keyLen
    );

    if (error) { setErrorMsg('Error: ' + error); return; }

    setFinalResult(result);
    setRawResult(resultRaw);

    const label = operation === 'Encryption'
      ? ['After SubBytes (round 1)', 'After ShiftRows (round 1)', 'After MixColumns (round 1)', 'After AddRoundKey (round 1)']
      : ['After InvShiftRows (round Nr-1)', 'After InvSubBytes (round Nr-1)', 'After AddRoundKey (round Nr-1)', 'After InvMixColumns (round Nr-1)'];

    setStep1(`${label[0]}:\n${steps.subBytes || '(not captured)'}`);
    setStep2(`${label[1]}:\n${steps.shiftRows || '(not captured)'}`);
    setStep3(`${label[2]}:\n${steps.mixColumns || '(not captured)'}`);
    setStep4(`${label[3]}:\n${steps.addRoundKey || '(not captured)'}`);
  };

  const saveToFile = () => {
    if (!finalResult) return;
    const blob = new Blob([finalResult], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aes_${operation.toLowerCase()}_result.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const loadFromFile = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      setInputText(event.target.result);
      setOperation('Decryption');
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="container">
      <h2>AES Encryption / Decryption Tool</h2>
      <p style={{ color: '#555', marginBottom: '10px' }}>
        IV (fixed): <code>{toHex(FIXED_IV)}</code>
      </p>

      <div className="config-section">
        {/* 1. Plaintext */}
        <div className="input-group">
          <label>1. Plaintext / Ciphertext Input (hex for decryption):</label>
          <textarea
            placeholder="Enter text here... (for decryption, paste hex from the output)"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
          ></textarea>
          <div className="file-load-row">
            <label className="load-btn">
              Load ciphertext from .txt file
              <input type="file" accept=".txt" onChange={loadFromFile} style={{ display: 'none' }} />
            </label>
          </div>
        </div>

        {/* 2. Secret key */}
        <div className="input-group">
          <label>2. Secret Key (password or key string):</label>
          <input
            type="text"
            placeholder="Enter password or key string..."
            value={secretKey}
            onChange={(e) => setSecretKey(e.target.value)}
            className="text-input"
          />
        </div>

        <div className="controls-row">
          {/* 3. Operation */}
          <div className="input-group shrink">
            <label>3. Select Operation:</label>
            <select value={operation} onChange={(e) => setOperation(e.target.value)}>
              <option value="Encryption">Encryption</option>
              <option value="Decryption">Decryption</option>
            </select>
          </div>

          {/* 4. Mode */}
          <div className="input-group shrink">
            <label>4. Select AES Mode:</label>
            <select value={aesMode} onChange={(e) => setAesMode(e.target.value)}>
              <option value="ECB">ECB (Electronic Codebook)</option>
              <option value="CBC">CBC (Cipher Block Chaining)</option>
              <option value="CFB">CFB (Cipher Feedback)</option>
            </select>
          </div>

          {/* 5. Key Length */}
          <div className="input-group shrink">
            <label>5. Select Key Length:</label>
            <div className="radio-group">
              <label><input type="radio" value="128-bit" checked={keyLength === '128-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 128-bit (10 rounds)</label>
              <label><input type="radio" value="192-bit" checked={keyLength === '192-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 192-bit (12 rounds)</label>
              <label><input type="radio" value="256-bit" checked={keyLength === '256-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 256-bit (14 rounds)</label>
            </div>
          </div>
        </div>
      </div>

      {errorMsg && <p className="error-msg">{errorMsg}</p>}

      <div className="actions">
        <button className="primary-btn" onClick={handleProcess}>
          {operation === 'Encryption' ? 'Encrypt' : 'Decrypt'}
        </button>
      </div>

      <hr />

      <h3>Final Result:</h3>
      <div className="result-area">
        <div className="final-output">{finalResult || '(Results will appear here)'}</div>
        {finalResult && (
          <button className="save-btn" onClick={saveToFile}>
            Save to .txt file
          </button>
        )}
      </div>

      <h3>Intermediate Steps (Round 1 State — 4×4 hex matrix):</h3>
      <div className="steps-container">
        <div className="step-card">
          <h4>1. Byte Substitution into the S-box.</h4>
          <div className="step-output">{step1 || 'Waiting for execution...'}</div>
        </div>

        <div className="step-card">
          <h4>2. Shift Rows.</h4>
          <div className="step-output">{step2 || 'Waiting for execution...'}</div>
        </div>

        <div className="step-card">
          <h4>3. Mix Column.</h4>
          <div className="step-output">{step3 || 'Waiting for execution...'}</div>
        </div>

        <div className="step-card">
          <h4>4. Subkey XORed with the intermediate result (AddRoundKey).</h4>
          <div className="step-output">{step4 || 'Waiting for execution...'}</div>
        </div>
      </div>
    </div>
  );
}

export default App
