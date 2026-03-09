import { useState } from 'react'
import './App.css'

function App() {
  // Input states
  const [inputText, setInputText] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [operation, setOperation] = useState('Encryption');
  const [aesMode, setAesMode] = useState('ECB');
  const [keyLength, setKeyLength] = useState('128-bit');

  // Output states
  const [finalResult, setFinalResult] = useState('');
  const [step1, setStep1] = useState('');
  const [step2, setStep2] = useState('');
  const [step3, setStep3] = useState('');
  const [step4, setStep4] = useState('');

  const handleProcess = () => {
    // Dummy intermediate data to show the UI works
    setFinalResult(`(This will be the final ${operation} result)`);
    setStep1(`Step 1 Output:\n...\n(Waiting for algorithm)`);
    setStep2(`Step 2 Output:\n...\n(Waiting for algorithm)`);
    setStep3(`Step 3 Output:\n...\n(Waiting for algorithm)`);
    setStep4(`Step 4 Output:\n...\n(Waiting for algorithm)`);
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
    // Reset the file input so the same file can be loaded again
    e.target.value = '';
  };

  return (
    <div className="container">
      <h2>AES Encryption/Decryption Tool</h2>

      <div className="config-section">
        <div className="input-group">
          <label>Plaintext / Ciphertext Input:</label>
          <textarea
            placeholder="Enter text here..."
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
          ></textarea>
          <div className="file-load-row">
            <label className="load-btn">
              Load ciphertext from .txt file
              <input
                type="file"
                accept=".txt"
                onChange={loadFromFile}
                style={{ display: 'none' }}
              />
            </label>
          </div>
        </div>

        <div className="input-group">
          <label>Secret Key:</label>
          <input
            type="text"
            placeholder="Enter password or key string..."
            value={secretKey}
            onChange={(e) => setSecretKey(e.target.value)}
            className="text-input"
          />
        </div>

        <div className="controls-row">
          <div className="input-group shrink">
            <label>Operation:</label>
            <select value={operation} onChange={(e) => setOperation(e.target.value)}>
              <option value="Encryption">Encryption</option>
              <option value="Decryption">Decryption</option>
            </select>
          </div>

          <div className="input-group shrink">
            <label>AES Mode:</label>
            <select value={aesMode} onChange={(e) => setAesMode(e.target.value)}>
              <option value="ECB">ECB</option>
              <option value="CBC">CBC</option>
              <option value="CFB">CFB</option>
            </select>
          </div>

          <div className="input-group shrink">
            <label>Key Length:</label>
            <div className="radio-group">
              <label><input type="radio" value="128-bit" checked={keyLength === '128-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 128-bit</label>
              <label><input type="radio" value="192-bit" checked={keyLength === '192-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 192-bit</label>
              <label><input type="radio" value="256-bit" checked={keyLength === '256-bit'} onChange={(e) => setKeyLength(e.target.value)} /> 256-bit</label>
            </div>
          </div>
        </div>
      </div>

      <div className="actions">
        <button className="primary-btn" onClick={handleProcess}>Process Data</button>
      </div>

      <hr />

      <h3>Final Result:</h3>
      <div className="result-area">
        <div className="final-output">{finalResult || "(Results will appear here)"}</div>
        {finalResult && (
          <button className="save-btn" onClick={saveToFile}>
            Save to .txt file
          </button>
        )}
      </div>

    </div>
  );
}

export default App
