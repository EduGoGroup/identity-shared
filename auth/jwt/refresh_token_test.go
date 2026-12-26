package jwt_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/EduGoGroup/identity-shared/auth"
	"github.com/EduGoGroup/identity-shared/auth/jwt"
)

func TestGenerateRefreshToken_Shape(t *testing.T) {
	t.Parallel()

	before := time.Now()
	rt, err := jwt.GenerateRefreshToken(24 * time.Hour)
	require.NoError(t, err)
	require.NotNil(t, rt)

	assert.True(t, strings.HasPrefix(rt.Token, jwt.RefreshTokenPrefix), "el token debe llevar el prefijo rft_")

	entropy, err := base64.URLEncoding.DecodeString(strings.TrimPrefix(rt.Token, jwt.RefreshTokenPrefix))
	require.NoError(t, err, "el cuerpo del token es base64 URL-safe")
	assert.Len(t, entropy, 32, "256 bits de entropía")

	assert.Equal(t, jwt.HashRefreshToken(rt.Token), rt.TokenHash)
	assert.Len(t, rt.TokenHash, 64, "SHA-256 en hex son 64 caracteres")
	assert.NotEqual(t, rt.Token, rt.TokenHash)
	assert.WithinDuration(t, before.Add(24*time.Hour), rt.ExpiresAt, 5*time.Second)
}

func TestGenerateRefreshToken_IsUniquePerCall(t *testing.T) {
	t.Parallel()

	first, err := jwt.GenerateRefreshToken(time.Hour)
	require.NoError(t, err)
	second, err := jwt.GenerateRefreshToken(time.Hour)
	require.NoError(t, err)

	assert.NotEqual(t, first.Token, second.Token)
	assert.NotEqual(t, first.TokenHash, second.TokenHash)
}

func TestGenerateRefreshToken_RejectsNonPositiveTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ttl  time.Duration
	}{
		{name: "ttl cero", ttl: 0},
		{name: "ttl negativo", ttl: -time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt, err := jwt.GenerateRefreshToken(tc.ttl)
			assert.Nil(t, rt, "no debe emitirse una credencial ya vencida")
			assert.ErrorIs(t, err, auth.ErrInvalidInput)
		})
	}
}

// TestHashRefreshToken_HashesThePrefixedString cementa QUÉ se hashea: la cadena completa, prefijo
// incluido. Si alguien recortara el prefijo antes de hashear, todos los hashes ya persistidos
// dejarían de coincidir y cada sesión viva quedaría invalidada.
func TestHashRefreshToken_HashesThePrefixedString(t *testing.T) {
	t.Parallel()

	rt, err := jwt.GenerateRefreshToken(time.Hour)
	require.NoError(t, err)

	withPrefix := sha256.Sum256([]byte(rt.Token))
	assert.Equal(t, hex.EncodeToString(withPrefix[:]), rt.TokenHash)

	withoutPrefix := sha256.Sum256([]byte(strings.TrimPrefix(rt.Token, jwt.RefreshTokenPrefix)))
	assert.NotEqual(t, hex.EncodeToString(withoutPrefix[:]), rt.TokenHash,
		"el hash del cuerpo sin prefijo NO es el hash persistido")
}

func TestHashRefreshToken_IsDeterministic(t *testing.T) {
	t.Parallel()

	const sample = "rft_abc"

	hash := jwt.HashRefreshToken(sample)
	assert.Equal(t, hash, jwt.HashRefreshToken(sample))
	assert.NotEqual(t, hash, jwt.HashRefreshToken("rft_abd"))
	assert.Len(t, hash, 64)
	assert.Equal(t, strings.ToLower(hash), hash, "hex en minúscula")
}

// Vector dorado de la derivación (identity ADR-0030, punto 2), calculado FUERA de Go:
//
//	printf 'identity-core/refresh-rotation/v1\0%s\0%s' "$PRESENTED" "$ROTATION_ID" \
//	  | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_'
//
// El refresh presentado son los bytes 0x00..0x1f y el id los bytes 0x20..0x3f. Si esta prueba se pone
// roja, la derivación cambió: cada pareja que un cliente tenga guardada dejaría de repetirse y una
// respuesta perdida volvería a acabar en reuso. No se toca el vector para que pase.
const (
	goldenPresented  = "rft_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	goldenRotationID = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
	goldenSuccessor  = "rft_HKjFRcS0LKdDDp6omPwgXMS_U0SQ1KjWcSxi7o_umkQ="
)

func TestDeriveRefreshToken_GoldenVector(t *testing.T) {
	t.Parallel()

	got, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)
	assert.Equal(t, goldenSuccessor, got)
}

// El derivado no puede distinguirse de uno sorteado: mismo prefijo, misma longitud, mismo alfabeto y
// mismo relleno. Un refresh sorteado usa base64 URL-safe CON relleno (44 caracteres); el rotation_id
// va SIN relleno (43). Mezclar las dos codificaciones daría un derivado de 47 caracteres.
func TestDeriveRefreshToken_LooksLikeAGeneratedOne(t *testing.T) {
	t.Parallel()

	generated, err := jwt.GenerateRefreshToken(time.Hour)
	require.NoError(t, err)
	id, err := jwt.NewRotationID()
	require.NoError(t, err)

	derived, err := jwt.DeriveRefreshToken(generated.Token, id)
	require.NoError(t, err)

	assert.Len(t, derived, len(generated.Token), "misma longitud que uno sorteado")
	assert.Len(t, derived, 48)
	assert.True(t, strings.HasPrefix(derived, jwt.RefreshTokenPrefix))

	body, err := base64.URLEncoding.Strict().DecodeString(strings.TrimPrefix(derived, jwt.RefreshTokenPrefix))
	require.NoError(t, err, "el cuerpo decodifica con la misma codificación que uno sorteado")
	assert.Len(t, body, 32)
}

// Ataque 9 del ADR-0030: no hay estado. Dos instancias con la misma pareja calculan el mismo sucesor.
func TestDeriveRefreshToken_IsPureAndDeterministic(t *testing.T) {
	t.Parallel()

	first, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)

	for range 50 {
		again, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
		require.NoError(t, err)
		require.Equal(t, first, again)
	}
}

// Un byte distinto en cualquiera de los dos da otro sucesor, en CUALQUIER posición. Cubre el ataque 5
// (el mismo id con otro refresh no significa nada) y el 6 (otro id con el mismo refresh no da la
// sucesora).
func TestDeriveRefreshToken_AnyByteChangesTheResult(t *testing.T) {
	t.Parallel()

	base, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)

	// Ataque 5: cada posición del refresh, cambiada, da otro sucesor con el mismo id.
	for i := range len(goldenPresented) {
		mutated := []byte(goldenPresented)
		mutated[i] ^= 0x01
		derived, err := jwt.DeriveRefreshToken(string(mutated), goldenRotationID)
		require.NoError(t, err)
		require.NotEqualf(t, base, derived, "posición %d del refresh", i)
	}

	// Ataque 6: cada posición del id, cambiada por otro carácter del alfabeto, da otro sucesor con
	// el mismo refresh. La última posición solo admite los caracteres canónicos.
	for i := range len(goldenRotationID) {
		replacement := byte('A')
		if goldenRotationID[i] == 'A' {
			replacement = 'E'
		}
		mutated := []byte(goldenRotationID)
		mutated[i] = replacement
		require.Truef(t, jwt.ValidRotationID(string(mutated)), "posición %d: el id cambiado sigue siendo válido", i)
		derived, err := jwt.DeriveRefreshToken(goldenPresented, string(mutated))
		require.NoError(t, err)
		require.NotEqualf(t, base, derived, "posición %d del id", i)
	}

	seen := map[string]struct{}{base: {}}
	for range 200 {
		id, err := jwt.NewRotationID()
		require.NoError(t, err)
		derived, err := jwt.DeriveRefreshToken(goldenPresented, id)
		require.NoError(t, err)
		_, dup := seen[derived]
		require.False(t, dup, "dos ids distintos no pueden dar el mismo sucesor")
		seen[derived] = struct{}{}
	}
}

// Ataques 2 y 2b del ADR-0030, en su parte pura. Dos portadores de la MISMA pareja (el dueño y quien
// la copió) obtienen la misma sucesora: ahí todavía no se ve nada. En la rotación siguiente cada uno
// sortea su propio id para esa sucesora, y los dos derivados divergen: el segundo en rotar no coincide
// con la fila que dejó el primero, y eso es lo que el servidor toma por reuso.
func TestDeriveRefreshToken_TwoHoldersConvergeThenDiverge(t *testing.T) {
	t.Parallel()

	owner, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)
	thief, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)
	require.Equal(t, owner, thief, "la misma pareja da la misma sucesora a los dos")

	ownerID, err := jwt.NewRotationID()
	require.NoError(t, err)
	thiefID, err := jwt.NewRotationID()
	require.NoError(t, err)
	require.NotEqual(t, ownerID, thiefID)

	ownerNext, err := jwt.DeriveRefreshToken(owner, ownerID)
	require.NoError(t, err)
	thiefNext, err := jwt.DeriveRefreshToken(thief, thiefID)
	require.NoError(t, err)

	assert.NotEqual(t, ownerNext, thiefNext, "con ids propios, la rotación siguiente diverge")
	assert.NotEqual(t, jwt.HashRefreshToken(ownerNext), jwt.HashRefreshToken(thiefNext))
	assert.Len(t, ownerNext, 48, "un derivado sirve de refresh presentado en la rotación siguiente")
}

// Ataque 3 del ADR-0030: si se pudiera derivar sin id (o con uno que no cumple el formato), ladrón y
// dueño generarían la misma cadena para siempre y el robo no se vería nunca. Sin id válido no hay
// derivado: ni vacío, ni «por defecto».
func TestDeriveRefreshToken_NeverDerivesWithoutAValidID(t *testing.T) {
	t.Parallel()

	for name, id := range invalidRotationIDs() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := jwt.DeriveRefreshToken(goldenPresented, id)
			assert.Empty(t, got, "no debe salir ningún sucesor")
			assert.ErrorIs(t, err, auth.ErrInvalidInput)
		})
	}
}

func TestDeriveRefreshToken_RejectsEmptyPresented(t *testing.T) {
	t.Parallel()

	got, err := jwt.DeriveRefreshToken("", goldenRotationID)
	assert.Empty(t, got)
	assert.ErrorIs(t, err, auth.ErrInvalidInput)
}

// Ataque 10 del ADR-0030: quien lee la base ve el SHA-256 del refresh, no el refresh. La derivación
// entra con el CLARO: con el hash persistido en su lugar sale otro sucesor, así que un volcado de la
// tabla no permite calcular ninguna sucesora ni conociendo el id.
func TestDeriveRefreshToken_UsesThePlaintextNotTheStoredHash(t *testing.T) {
	t.Parallel()

	fromPlaintext, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)

	fromStoredHash, err := jwt.DeriveRefreshToken(jwt.HashRefreshToken(goldenPresented), goldenRotationID)
	require.NoError(t, err)

	assert.NotEqual(t, fromPlaintext, fromStoredHash)
	assert.NotEqual(t, jwt.HashRefreshToken(fromPlaintext), jwt.HashRefreshToken(fromStoredHash))
}

// Ataque 11 del ADR-0030: un id predecible solo daña a quien lo sortea mal. El secreto del sucesor
// sale del refresh: con el id conocido y sin el refresh, cada refresh distinto da un sucesor distinto.
func TestDeriveRefreshToken_SecretComesFromTheRefreshNotTheID(t *testing.T) {
	t.Parallel()

	predictable := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	require.True(t, jwt.ValidRotationID(predictable))

	seen := map[string]struct{}{}
	for range 200 {
		rt, err := jwt.GenerateRefreshToken(time.Hour)
		require.NoError(t, err)
		derived, err := jwt.DeriveRefreshToken(rt.Token, predictable)
		require.NoError(t, err)
		_, dup := seen[derived]
		require.False(t, dup)
		seen[derived] = struct{}{}
	}
}

// Fija la composición exacta de la entrada del hash: dominio, separador, refresh completo, separador
// e id como texto. Está para que nadie «simplifique» quitando el dominio o los separadores.
func TestDeriveRefreshToken_InputIsDomainSeparated(t *testing.T) {
	t.Parallel()

	h := sha256.New()
	h.Write([]byte("identity-core/refresh-rotation/v1"))
	h.Write([]byte{0x00})
	h.Write([]byte(goldenPresented))
	h.Write([]byte{0x00})
	h.Write([]byte(goldenRotationID))
	want := jwt.RefreshTokenPrefix + base64.URLEncoding.EncodeToString(h.Sum(nil))

	got, err := jwt.DeriveRefreshToken(goldenPresented, goldenRotationID)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	plain := sha256.Sum256([]byte(goldenPresented + goldenRotationID))
	assert.NotEqual(t, jwt.RefreshTokenPrefix+base64.URLEncoding.EncodeToString(plain[:]), got,
		"sin dominio ni separadores sale otra cosa")
}

func TestNewRotationID_Shape(t *testing.T) {
	t.Parallel()

	id, err := jwt.NewRotationID()
	require.NoError(t, err)

	assert.Len(t, id, 43, "43 caracteres de base64url sin relleno")
	assert.NotContains(t, id, "=")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	require.NoError(t, err)
	assert.Len(t, raw, 32, "256 bits")
	assert.True(t, jwt.ValidRotationID(id))
}

func TestNewRotationID_IsUniquePerCall(t *testing.T) {
	t.Parallel()

	seen := map[string]struct{}{}
	for range 200 {
		id, err := jwt.NewRotationID()
		require.NoError(t, err)
		_, dup := seen[id]
		require.False(t, dup)
		seen[id] = struct{}{}
	}
}

func TestValidRotationID(t *testing.T) {
	t.Parallel()

	assert.True(t, jwt.ValidRotationID(goldenRotationID))

	for name, id := range invalidRotationIDs() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, jwt.ValidRotationID(id))
		})
	}
}

// invalidRotationIDs son las formas que no son «43 caracteres de base64url sin relleno que codifican
// 32 bytes». Ninguna se trunca ni se normaliza: se rechaza.
func invalidRotationIDs() map[string]string {
	return map[string]string{
		"vacío":                        "",
		"corto (42)":                   goldenRotationID[:42],
		"largo (44)":                   goldenRotationID + "A",
		"con relleno (44)":             goldenRotationID + "=",
		"relleno en lugar del último":  goldenRotationID[:42] + "=",
		"alfabeto estándar (+)":        "+" + goldenRotationID[1:],
		"alfabeto estándar (/)":        "/" + goldenRotationID[1:],
		"espacio delante":              " " + goldenRotationID[1:],
		"salto de línea dentro":        goldenRotationID[:20] + "\n" + goldenRotationID[21:],
		"salto de línea al final":      goldenRotationID[:42] + "\n",
		"byte nulo":                    goldenRotationID[:20] + "\x00" + goldenRotationID[21:],
		"no ASCII":                     goldenRotationID[:41] + "ñ",
		"hexadecimal de 32 bytes (64)": strings.Repeat("ab", 32),
		"un refresh en lugar del id":   goldenPresented,
		"bits sobrantes en el último":  goldenRotationID[:42] + "9",
		// Los dos siguientes protegen las comprobaciones de longitud: el decodificador de la librería
		// estándar ignora los saltos de línea, así que sin ellas estas cadenas decodificarían bien.
		"uno bueno más salto de línea (44)": goldenRotationID + "\n",
		"42 válidos más salto de línea":     strings.Repeat("A", 42) + "\n",
		"42 válidos más retorno de carro":   strings.Repeat("A", 42) + "\r",
		"espacios alrededor de uno bueno":   " " + goldenRotationID + " ",
	}
}
