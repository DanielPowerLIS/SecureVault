package securevault.comun.firma;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.UsuarioId;

/**
 *
 * @author adair
 */
public final class ContenidoFirmableOrden {

    private static final String FORMATO_REGISTRO =
            "SECUREVAULT-ORDEN-REGISTRO-1";

    private ContenidoFirmableOrden() {
    }
    
    public static byte[] paraRegistro(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentoRespaldo documento) {

        Objects.requireNonNull(solicitanteId, "El solicitante es obligatorio.");
        Objects.requireNonNull(monto, "El monto es obligatorio.");
        Objects.requireNonNull(beneficiario, "El beneficiario es obligatorio.");
        Objects.requireNonNull(descripcion, "La descripción es obligatoria.");
        Objects.requireNonNull(documento, "El documento de respaldo es obligatorio.");

        try (ByteArrayOutputStream contenido = new ByteArrayOutputStream();
             DataOutputStream salida = new DataOutputStream(contenido)) {

            escribirTexto(salida, FORMATO_REGISTRO);
            salida.writeLong(solicitanteId.getIdentificadorUsuario());
            escribirTexto(salida, monto.getImporte().toPlainString());
            escribirTexto(salida, beneficiario.getNombreBeneficiario());
            escribirTexto(salida, descripcion.getDetalleOperacion());
            escribirTexto(salida, documento.getNombreArchivo());
            escribirTexto(salida, documento.getTipoMime());
            salida.writeInt(documento.getTamanoBytes());
            byte[] hashDocumento = documento.getHashArchivo();
            salida.writeInt(hashDocumento.length);
            salida.write(hashDocumento);
            salida.flush();

            return contenido.toByteArray();
        } catch (IOException excepcion) {
            throw new IllegalStateException(
                    "No se pudo preparar el contenido de la firma.", excepcion);
        }
    }

    private static void escribirTexto(DataOutputStream salida, String texto)
            throws IOException {

        final ByteBuffer textoUtf8;
        try {
            textoUtf8 = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(texto));
        } catch (CharacterCodingException excepcion) {
            throw new IllegalArgumentException(
                    "El texto de la orden contiene caracteres Unicode inválidos.",
                    excepcion);
        }

        byte[] contenidoTexto = new byte[textoUtf8.remaining()];
        textoUtf8.get(contenidoTexto);

        salida.writeInt(contenidoTexto.length);
        salida.write(contenidoTexto);
    }
}

