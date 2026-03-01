// ═══════════════════════════════════════════════
// ARCHIVO DE PRUEBA — Código con vulnerabilidades
// ═══════════════════════════════════════════════

// ❌ HARDCODED SECRETS
const API_KEY = "sk-1234567890abcdef";
const DB_PASSWORD = "admin123";
const SECRET_TOKEN = "eyJhbGciOiJIUzI1NiJ9.secret";

// ❌ SQL INJECTION
function getUser(userId) {
    const query = "SELECT * FROM users WHERE id = " + userId;
    db.query(query);
}

// ❌ XSS — Cross-Site Scripting
function mostrarMensaje(userInput) {
    document.innerHTML = userInput;
    document.write(userInput);
}

// ❌ eval() peligroso
function ejecutarCodigo(input) {
    eval(input);
    setTimeout(input, 1000);
    new Function(input)();
}

// ❌ Variables de entorno sin validar
const puerto = process.env.PORT;
app.listen(puerto); // puede ser undefined

// ❌ console.log con datos sensibles
console.log("Password del usuario:", DB_PASSWORD);
console.log("API Key:", API_KEY);

// ✅ Versión segura de SQL (para comparar)
function getUserSeguro(userId) {
    const query = "SELECT * FROM users WHERE id = ?";
    db.query(query, [userId]);
}

// ✅ Versión segura de XSS
function mostrarMensajeSeguro(userInput) {
    document.textContent = userInput;
}
