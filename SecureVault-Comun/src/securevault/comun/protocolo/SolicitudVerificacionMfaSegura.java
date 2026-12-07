package securevault.comun.protocolo;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import securevault.comun.cifrado.CifradorHibrido;
import securevault.comun.cifrado.ExcepcionCifrado;

/**
 * Construye la segunda petición del inicio de sesión. El código MFA viaja
 * cifrado; el identificador del desafío solo correlaciona ambas fases.
 */
public final class SolicitudVerificacionMfaSegura {

    private static final int DIGITOS_CODIGO = 6;
    private static final int MAX_ID_DESAFIO = 128;

    private final CifradorHibrido cifrador = new CifradorHibrido();

    /**
     * Crea la petición cifrando el código y consume el arreglo recibido.
     *
     * @param desafioMfaId identificador devuelto por la primera fase
     * @param codigoMfa código de seis dígitos recibido por correo
     * @param llavePublicaServidor llave pública RSA confiable del servidor
     * @return mensaje VERIFICAR_CODIGO_MFA
     * @throws ExcepcionCifrado si falla el cifrado híbrido
     * @throws CharacterCodingException si el código no puede codificarse como UTF-8
     */
    public Mensaje crear(
            String desafioMfaId,
            char[] codigoMfa,
            PublicKey llavePublicaServidor)
            throws ExcepcionCifrado, CharacterCodingException {

        Objects.requireNonNull(desafioMfaId, "El desafío es obligatorio");
        Objects.requireNonNull(codigoMfa, "El código MFA es obligatorio");
        Objects.requireNonNull(
                llavePublicaServidor,
                "La llave pública del servidor es obligatoria");

        byte[] codigoBytes = null;
        byte[] codigoCifrado = null;
        try {
            if (desafioMfaId.trim().isEmpty()
                    || desafioMfaId.length() > MAX_ID_DESAFIO) {
                throw new IllegalArgumentException(
                        "El identificador del desafío no es válido");
            }
            validarCodigo(codigoMfa);

            ByteBuffer codificado = StandardCharsets.UTF_8
                    .newEncoder()
                    .encode(CharBuffer.wrap(codigoMfa));
            codigoBytes = new byte[codificado.remaining()];
            codificado.get(codigoBytes);
            if (codificado.hasArray()) {
                Arrays.fill(codificado.array(), (byte) 0);
            }

            codigoCifrado = cifrador.cifrar(
                    llavePublicaServidor,
                    CifradorHibrido.TIPO_MFA,
                    codigoBytes);
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(Mensaje.CAMPO_DESAFIO_MFA_ID, desafioMfaId);
            campos.put(Mensaje.CAMPO_CODIGO_MFA_CIFRADO,
                    Base64.getEncoder().encodeToString(codigoCifrado));
            return new Mensaje(TipoMensaje.VERIFICAR_CODIGO_MFA, campos);
        } finally {
            Arrays.fill(codigoMfa, (char) 0);
            limpiar(codigoBytes);
            limpiar(codigoCifrado);
        }
    }

    private static void validarCodigo(char[] codigo) {
        if (codigo.length != DIGITOS_CODIGO) {
            throw new IllegalArgumentException(
                    "El código MFA debe tener seis dígitos");
        }
        for (char digito : codigo) {
            if (digito < '0' || digito > '9') {
                throw new IllegalArgumentException(
                        "El código MFA solo admite dígitos");
            }
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
