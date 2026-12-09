package securevault.comun.firma;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;

/**
 *
 * @author adair
 */
public final class ContenidoFirmableDecision {

    private static final String FORMATO_DECISION = "SECUREVAULT-ORDEN-DECISION-1";

    private ContenidoFirmableDecision() {
    }

    public static byte[] paraDecision(DetalleOrden detalle, UsuarioId autorizadorId,
            DecisionOrden decision) throws GeneralSecurityException {
        Objects.requireNonNull(detalle, "El detalle de la orden es obligatorio.");
        Objects.requireNonNull(autorizadorId, "El autorizador es obligatorio.");
        Objects.requireNonNull(decision, "La decisión es obligatoria.");
        ResumenOrden resumen = detalle.getResumen();
        if (resumen.getSolicitanteId().getIdentificadorUsuario()
                == autorizadorId.getIdentificadorUsuario()) {
            throw new IllegalArgumentException("El solicitante no puede decidir sobre su propia orden.");
        }
        byte[] contenidoOriginal = null;
        byte[] firmaSolicitante = null;
        byte[] publicaSolicitante = null;
        byte[] huellaContenidoOriginal = null;
        byte[] huellaPublicaSolicitante = null;
        try {
            contenidoOriginal = ContenidoFirmableOrden.paraRegistroConDocumentos(
                    resumen.getSolicitanteId(), resumen.getMonto(), resumen.getBeneficiario(),
                    resumen.getDescripcion(), detalle.getDocumentos());
            firmaSolicitante = detalle.getFirmaSolicitante();
            publicaSolicitante = detalle.getLlavePublicaSolicitanteDer();
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            huellaContenidoOriginal = sha256.digest(contenidoOriginal);
            huellaPublicaSolicitante = sha256.digest(publicaSolicitante);
            try (ByteArrayOutputStream contenido = new ByteArrayOutputStream();
                 DataOutputStream salida = new DataOutputStream(contenido)) {
                escribirTexto(salida, FORMATO_DECISION);
                salida.writeLong(resumen.getFolio().getNumeroFolio());
                salida.writeLong(resumen.getSolicitanteId().getIdentificadorUsuario());
                salida.writeLong(autorizadorId.getIdentificadorUsuario());
                escribirTexto(salida, decision.getEstadoFinal().name());
                escribirTexto(salida, decision.getMotivoDecision());
                escribirBytes(salida, huellaContenidoOriginal);
                escribirBytes(salida, firmaSolicitante);
                escribirBytes(salida, huellaPublicaSolicitante);
                salida.flush();
                return contenido.toByteArray();
            }
        } catch (IOException excepcion) {
            throw new IllegalStateException("No se pudo preparar el contenido de la decisión.", excepcion);
        } finally {
            limpiar(contenidoOriginal);
            limpiar(firmaSolicitante);
            limpiar(publicaSolicitante);
            limpiar(huellaContenidoOriginal);
            limpiar(huellaPublicaSolicitante);
        }
    }

    public static byte[] calcularHuellaDecision(DetalleOrden detalle, UsuarioId autorizadorId,
            DecisionOrden decision) throws GeneralSecurityException {
        byte[] contenido = paraDecision(detalle, autorizadorId, decision);
        try {
            return MessageDigest.getInstance("SHA-256").digest(contenido);
        } finally {
            limpiar(contenido);
        }
    }

    private static void escribirTexto(DataOutputStream salida, String texto) throws IOException {
        final ByteBuffer textoUtf8;
        try {
            textoUtf8 = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(texto));
        } catch (CharacterCodingException excepcion) {
            throw new IllegalArgumentException("La decisión contiene caracteres Unicode inválidos.", excepcion);
        }
        byte[] contenido = new byte[textoUtf8.remaining()];
        textoUtf8.get(contenido);
        try {
            escribirBytes(salida, contenido);
        } finally {
            limpiar(contenido);
        }
    }

    private static void escribirBytes(DataOutputStream salida, byte[] contenido) throws IOException {
        salida.writeInt(contenido.length);
        salida.write(contenido);
    }

    private static void limpiar(byte[] contenido) {
        if (contenido != null) {
            Arrays.fill(contenido, (byte) 0);
        }
    }
}
