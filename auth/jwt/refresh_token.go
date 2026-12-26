package jwt

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/EduGoGroup/identity-shared/auth"
)

// RefreshTokenPrefix es el prefijo de todo refresh token emitido por este módulo (identity ADR-0003).
//
// Sirve para reconocer de un vistazo qué clase de credencial es una cadena suelta —en un log, en una
// cabecera o en una tabla— y para que un secreto filtrado sea detectable por escáneres de secretos.
const RefreshTokenPrefix = "rft_"

// refreshTokenEntropyBytes es la cantidad de bytes aleatorios de un refresh token: 256 bits, muy por
// encima de lo que un atacante puede recorrer, y suficiente para que la unicidad no necesite
// comprobación contra la base de datos.
const refreshTokenEntropyBytes = 32

// RefreshToken es un refresh token recién emitido, con las dos caras que necesita el emisor.
//
// Token es el secreto en claro: se entrega al cliente y no debe persistirse. TokenHash es lo que se
// guarda, de modo que un volcado de la tabla de sesiones no permita renovar nada. ExpiresAt es el
// instante en que la credencial deja de ser canjeable, calculado en la emisión.
type RefreshToken struct {
	Token     string
	TokenHash string
	ExpiresAt time.Time
}

// GenerateRefreshToken emite un refresh token opaco con 256 bits de entropía criptográfica y su hash
// para persistir, con expiración a `ttl` del instante actual.
//
// El token es RefreshTokenPrefix seguido de la codificación base64 URL-safe de los bytes aleatorios.
// No es un JWT y no lleva información dentro: su única función es ser canjeable por el emisor, que
// resuelve el resto contra su propio almacén.
//
// `ttl` debe ser estrictamente positivo; si no, devuelve un error que envuelve auth.ErrInvalidInput.
// La validación es deliberada: sin ella un ttl cero o negativo produce en silencio una credencial ya
// vencida, que el cliente acepta como buena y solo falla al primer canje.
func GenerateRefreshToken(ttl time.Duration) (*RefreshToken, error) {
	if ttl <= 0 {
		return nil, fmt.Errorf("%w: ttl debe ser mayor que cero", auth.ErrInvalidInput)
	}

	buf := make([]byte, refreshTokenEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("no se pudo generar entropía para el refresh token: %w", err)
	}

	token := RefreshTokenPrefix + base64.URLEncoding.EncodeToString(buf)

	return &RefreshToken{
		Token:     token,
		TokenHash: HashRefreshToken(token),
		ExpiresAt: time.Now().Add(ttl),
	}, nil
}

// rotationIDLength es la longitud exacta de un rotation_id: los 32 bytes aleatorios en base64 URL-safe
// SIN relleno. Un refresh lleva la misma cantidad de bytes CON relleno (44 caracteres): son dos
// codificaciones distintas a propósito, y ninguna de las dos se cambia.
const rotationIDLength = 43

// rotationIDBytes es la cantidad de bytes aleatorios de un rotation_id: 256 bits.
const rotationIDBytes = 32

// refreshRotationDomain separa la entrada de la derivación de cualquier otro uso de SHA-256 sobre un
// refresh, empezando por HashRefreshToken. El sufijo de versión existe para que un cambio de la
// derivación sea OTRA derivación, no una reinterpretación silenciosa de esta.
const refreshRotationDomain = "identity-core/refresh-rotation/v1"

// NewRotationID sortea un rotation_id: 32 bytes del generador criptográfico del sistema, en base64
// URL-safe sin relleno (43 caracteres).
//
// El rotation_id acompaña a un refresh desde que el cliente lo guarda (identity ADR-0030, punto 7) y
// es lo que permite repetir una rotación cuya respuesta se perdió. Se sortea; NUNCA se calcula a
// partir del refresh ni de una clave: si dos portadores del mismo refresh pudieran llegar al mismo
// id, se seguirían el uno al otro sin que el robo se viera jamás.
func NewRotationID() (string, error) {
	buf := make([]byte, rotationIDBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("no se pudo generar entropía para el rotation_id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidRotationID dice si `id` tiene la forma exacta de un rotation_id: 43 caracteres de base64
// URL-safe, sin relleno, que codifican 32 bytes.
//
// Es estricta: no recorta espacios, no acepta relleno ni el alfabeto estándar, y rechaza la
// codificación no canónica (bits sobrantes distintos de cero en el último carácter). Quien valida no
// trunca ni normaliza: un id que no cumple se rechaza entero, porque dos escrituras del «mismo» id
// darían dos sucesores distintos.
func ValidRotationID(id string) bool {
	if len(id) != rotationIDLength {
		return false
	}
	// La longitud ya se comprobó sobre la cadena cruda: el decodificador de la librería estándar
	// ignora `\r` y `\n`, así que una cadena de 43 bytes con un salto de línea decodifica menos de
	// 32 bytes y cae en la comparación de abajo.
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil {
		return false
	}
	return len(raw) == rotationIDBytes
}

// DeriveRefreshToken calcula el refresh sucesor de una rotación que llega con rotation_id (identity
// ADR-0030, punto 2):
//
//	sucesor = "rft_" + base64url( SHA-256( dominio ‖ 0x00 ‖ presented ‖ 0x00 ‖ rotationID ) )
//
// Es pura y determinista: la misma pareja da siempre el mismo sucesor, en cualquier proceso y sin
// clave del servidor. Eso es lo que permite repetir una rotación: quien vuelve con la misma pareja
// recibe la misma sesión, y el servidor lo comprueba comparando el hash del derivado con el de la
// fila sucesora.
//
// El resultado tiene exactamente la forma de un refresh sorteado por GenerateRefreshToken —mismo
// prefijo, misma codificación con relleno, 48 caracteres— y se persiste igual: solo su
// HashRefreshToken.
//
// Qué entra al hash, y no se cambia: `presented` es la cadena COMPLETA que presentó el cliente, con
// RefreshTokenPrefix incluido, y `rotationID` es el texto tal como llegó, sin decodificar. Los dos
// separadores y la longitud fija del id hacen que la entrada no sea ambigua.
//
// `presented` es el refresh EN CLARO, nunca su hash: el secreto del sucesor sale de ahí, y por eso un
// volcado de la tabla de sesiones no permite calcular ninguna sucesora.
//
// Devuelve un error que envuelve auth.ErrInvalidInput si `presented` está vacío o si `rotationID` no
// cumple ValidRotationID. No hay derivación sin id: derivar solo del refresh haría que ladrón y dueño
// generasen la misma cadena para siempre.
func DeriveRefreshToken(presented, rotationID string) (string, error) {
	if presented == "" {
		return "", fmt.Errorf("%w: el refresh presentado no puede estar vacío", auth.ErrInvalidInput)
	}
	if !ValidRotationID(rotationID) {
		return "", fmt.Errorf("%w: el rotation_id no tiene el formato esperado", auth.ErrInvalidInput)
	}

	h := sha256.New()
	h.Write([]byte(refreshRotationDomain))
	h.Write([]byte{0x00})
	h.Write([]byte(presented))
	h.Write([]byte{0x00})
	h.Write([]byte(rotationID))

	return RefreshTokenPrefix + base64.URLEncoding.EncodeToString(h.Sum(nil)), nil
}

// HashRefreshToken devuelve el SHA-256 del token en hexadecimal minúscula. Es pura y determinista:
// la misma entrada da siempre la misma salida, y es la única forma correcta de buscar un refresh
// token presentado por un cliente dentro del almacén.
//
// El hash se calcula sobre la CADENA COMPLETA, con RefreshTokenPrefix incluido. No es un detalle
// cosmético: es la definición de la entrada del hash. Si algún día se recortara el prefijo antes de
// hashear, todos los hashes ya persistidos dejarían de coincidir y cada sesión viva quedaría
// invalidada de golpe. No cambies qué se hashea.
func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
