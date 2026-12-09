package securevault.comun.dominio;

import java.util.Arrays;
import java.util.Objects;


/**
 *
 * @author adair
 */public final class DetalleOrden {

    private final ResumenOrden resumen;
    private final DocumentoRespaldo documento;
    private final byte[] firmaSolicitante;
    private final byte[] llavePublicaSolicitanteDer;

    public DetalleOrden(
            ResumenOrden resumen,
            DocumentoRespaldo documento,
            byte[] firmaSolicitante,
            byte[] llavePublicaSolicitanteDer) {

        this.resumen = Objects.requireNonNull(resumen,
                "El resumen de la orden es obligatorio.");
        this.documento = Objects.requireNonNull(documento,
                "El documento de respaldo es obligatorio.");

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
    }

    public ResumenOrden getResumen() {
        return resumen;
    }

    public DocumentoRespaldo getDocumento() {
        return documento;
    }

    public byte[] getFirmaSolicitante() {
        return Arrays.copyOf(firmaSolicitante, firmaSolicitante.length);
    }

    public byte[] getLlavePublicaSolicitanteDer() {
        return Arrays.copyOf(llavePublicaSolicitanteDer, llavePublicaSolicitanteDer.length);
    }
}
