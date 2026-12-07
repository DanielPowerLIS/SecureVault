package securevault.server.seguridad;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import securevault.comun.cifrado.CifradorHibrido;
import securevault.comun.cifrado.ExcepcionCifrado;

/** Descifra solicitudes de autenticación cifradas con un sobre híbrido. */
public final class DescifradorAutenticacion {

    private static final int MAX_USUARIO_BYTES = 128;
    private static final int MAX_CONTRASENA_BYTES = 1024;
    private static final int DIGITOS_CODIGO_MFA = 6;
    private static final int TAMANO_CABECERA_HIBRIDA = 4;
    private static final int MAX_LLAVE_RSA_BYTES = 512;
    private static final int SOBRECARGA_AES_GCM_BYTES = 28;

    private static final int MAX_LOGIN_EN_CLARO =
            2 * Integer.BYTES
            + MAX_USUARIO_BYTES
            + MAX_CONTRASENA_BYTES;

    private static final int MAX_LOGIN_SOBRE = TAMANO_CABECERA_HIBRIDA
            + MAX_LLAVE_RSA_BYTES
            + MAX_LOGIN_EN_CLARO
            + SOBRECARGA_AES_GCM_BYTES;

    private static final int MAX_CODIGO_SOBRE = TAMANO_CABECERA_HIBRIDA
            + MAX_LLAVE_RSA_BYTES
            + DIGITOS_CODIGO_MFA
            + SOBRECARGA_AES_GCM_BYTES;

    private static final String CONTENIDO_INVALIDO =
            "El contenido cifrado de autenticación no es válido.";

    private final PrivateKey llavePrivadaServidor;
    private final CifradorHibrido cifrador;

    public DescifradorAutenticacion(PrivateKey llavePrivadaServidor) {
        this.llavePrivadaServidor = Objects.requireNonNull(
                llavePrivadaServidor,
                "La llave privada del servidor es obligatoria");
        this.cifrador = new CifradorHibrido();
    }

    /** Descifra el paquete [longitud usuario][usuario][longitud contraseña][contraseña]. */
    public Credenciales descifrarCredenciales(String credencialesCifradas)
            throws ExcepcionCifrado {

        byte[] sobre = null;
        byte[] datos = null;
        byte[] usuarioBytes = null;
        byte[] contrasenaBytes = null;
        char[] usuarioChars = null;
        char[] contrasenaChars = null;

        try {
            sobre = decodificarBase64(
                    credencialesCifradas, MAX_LOGIN_SOBRE);
            datos = cifrador.descifrar(
                    llavePrivadaServidor,
                    CifradorHibrido.TIPO_LOGIN,
                    sobre);

            ByteBuffer buffer = ByteBuffer.wrap(datos);
            if (buffer.remaining() < 2 * Integer.BYTES) {
                throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
            }

            int longitudUsuario = buffer.getInt();
            if (longitudUsuario <= 0
                    || longitudUsuario > MAX_USUARIO_BYTES
                    || longitudUsuario > buffer.remaining() - Integer.BYTES) {
                throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
            }

            usuarioBytes = new byte[longitudUsuario];
            buffer.get(usuarioBytes);

            int longitudContrasena = buffer.getInt();
            if (longitudContrasena <= 0
                    || longitudContrasena > MAX_CONTRASENA_BYTES
                    || longitudContrasena != buffer.remaining()) {
                throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
            }

            contrasenaBytes = new byte[longitudContrasena];
            buffer.get(contrasenaBytes);

            usuarioChars = decodificarUtf8(usuarioBytes);
            contrasenaChars = decodificarUtf8(contrasenaBytes);

            String nombreUsuario = new String(usuarioChars);
            Credenciales resultado =
                    new Credenciales(nombreUsuario, contrasenaChars);
            contrasenaChars = null;
            return resultado;
        } finally {
            limpiar(sobre);
            limpiar(datos);
            limpiar(usuarioBytes);
            limpiar(contrasenaBytes);
            limpiar(usuarioChars);
            limpiar(contrasenaChars);
        }
    }

    /** Descifra y valida el código MFA de seis dígitos. */
    public char[] descifrarCodigoMfa(String codigoCifrado)
            throws ExcepcionCifrado {

        byte[] sobre = null;
        byte[] datos = null;
        char[] codigo = null;
        try {
            sobre = decodificarBase64(codigoCifrado, MAX_CODIGO_SOBRE);
            datos = cifrador.descifrar(
                    llavePrivadaServidor,
                    CifradorHibrido.TIPO_MFA,
                    sobre);
            codigo = decodificarUtf8(datos);

            if (codigo.length != DIGITOS_CODIGO_MFA) {
                throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
            }
            for (char digito : codigo) {
                if (digito < '0' || digito > '9') {
                    throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
                }
            }

            char[] resultado = codigo;
            codigo = null;
            return resultado;
        } finally {
            limpiar(sobre);
            limpiar(datos);
            limpiar(codigo);
        }
    }

    private static byte[] decodificarBase64(String valor, int maxBytes)
            throws ExcepcionCifrado {

        if (valor == null || valor.isEmpty()) {
            throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
        }

        int maxCaracteresBase64 = ((maxBytes + 2) / 3) * 4;
        if (valor.length() > maxCaracteresBase64) {
            throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
        }

        byte[] resultado;
        try {
            resultado = Base64.getDecoder().decode(valor);
        } catch (IllegalArgumentException excepcion) {
            throw new ExcepcionCifrado(CONTENIDO_INVALIDO, excepcion);
        }

        if (resultado.length > maxBytes) {
            limpiar(resultado);
            throw new ExcepcionCifrado(CONTENIDO_INVALIDO);
        }
        return resultado;
    }

    private static char[] decodificarUtf8(byte[] datos)
            throws ExcepcionCifrado {

        CharBuffer buffer = null;
        try {
            buffer = StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(datos));

            char[] resultado = new char[buffer.remaining()];
            buffer.get(resultado);
            return resultado;
        } catch (CharacterCodingException excepcion) {
            throw new ExcepcionCifrado(CONTENIDO_INVALIDO, excepcion);
        } finally {
            if (buffer != null && buffer.hasArray()) {
                Arrays.fill(buffer.array(), '\0');
            }
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }

    private static void limpiar(char[] datos) {
        if (datos != null) {
            Arrays.fill(datos, '\0');
        }
    }

    /** Contenedor temporal que permite transferir y limpiar la contraseña. */
    public static final class Credenciales implements AutoCloseable {

        private final String nombreUsuario;
        private char[] contrasena;

        private Credenciales(String nombreUsuario, char[] contrasena) {
            this.nombreUsuario = nombreUsuario;
            this.contrasena = contrasena;
        }

        public String getNombreUsuario() {
            return nombreUsuario;
        }

        public char[] tomarContrasena() {
            if (contrasena == null) {
                throw new IllegalStateException(
                        "La contraseña ya fue tomada.");
            }

            char[] resultado = contrasena;
            contrasena = null;
            return resultado;
        }

        @Override
        public void close() {
            limpiar(contrasena);
            contrasena = null;
        }
    }
}
