package securevault.comun.dominio;

import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;


/**
 *
 * @author adair
 */public final class DetalleOrden {

    private final ResumenOrden resumen;
    private final DocumentosRespaldo documentos;
    private final byte[] firmaSolicitante;
    private final byte[] llavePublicaSolicitanteDer;

    public DetalleOrden(
            ResumenOrden resumen,
            List<DocumentoRespaldo> documentos,
            byte[] firmaSolicitante,
            byte[] llavePublicaSolicitanteDer) {

        this(resumen, new DocumentosRespaldo(Collections.singletonList(documento)),
                firmaSolicitante, llavePublicaSolicitanteDer);
    }

    public static DetalleOrden conDocumentos(ResumenOrden resumen,
            DocumentosRespaldo documentos, byte[] firmaSolicitante,
            byte[] llavePublicaSolicitanteDer) {
        return new DetalleOrden(resumen, documentos, firmaSolicitante, llavePublicaSolicitanteDer);
    }

    private DetalleOrden(ResumenOrden resumen, DocumentosRespaldo documentos,
            byte[] firmaSolicitante, byte[] llavePublicaSolicitanteDer) {

        this.resumen = Objects.requireNonNull(resumen,
                "El resumen de la orden es obligatorio.");
        this.documentos = Objects.requireNonNull(documentos,
                "Los documentos de respaldo son obligatorios.");

        if (firmaSolicitante == null
                || firmaSolicitante.length < 256 || firmaSolicitante.length > 512) {
            throw new IllegalArgumentException(
                    "El tamaño de la firma del solicitante no es válido.");
        }
        if (llavePublicaSolicitanteDer == null
                || llavePublicaSolicitanteDer.length == 0
                || llavePublicaSolicitanteDer.length > 1024) {
            throw new IllegalArgumentException(
                    "El tamaño de la llave pública del solicitante no es válido.");
        }

        this.firmaSolicitante = Arrays.copyOf(
                firmaSolicitante, firmaSolicitante.length);
        this.llavePublicaSolicitanteDer = Arrays.copyOf(
                llavePublicaSolicitanteDer, llavePublicaSolicitanteDer.length);
        this.documentos = Collections.unmodifiableList(
                new ArrayList<>(documentos));
    }

    public ResumenOrden getResumen() {
        return resumen;
    }

    public DocumentoRespaldo getDocumento() {
        if (documentos.getCantidad() != 1) {
            throw new IllegalStateException("La orden contiene varios documentos. Consulta la colección completa.");
        }
        return documentos.getDocumentos().get(0);
    }

    public DocumentosRespaldo getDocumentos() {
        return documentos;
    }

    public byte[] getFirmaSolicitante() {
        return Arrays.copyOf(firmaSolicitante, firmaSolicitante.length);
    }

    public byte[] getLlavePublicaSolicitanteDer() {
        return Arrays.copyOf(llavePublicaSolicitanteDer, llavePublicaSolicitanteDer.length);
    }
}
