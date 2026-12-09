package securevault.comun.dominio;

import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;


/**
 *
 * @author adair
 */public final class DetalleOrden {

    private final ResumenOrden resumen;
    private final List<DocumentoRespaldo> documentos;
    private final byte[] firmaSolicitante;
    private final byte[] llavePublicaSolicitanteDer;

    public DetalleOrden(
            ResumenOrden resumen,
            List<DocumentoRespaldo> documentos,
            byte[] firmaSolicitante,
            byte[] llavePublicaSolicitanteDer) {

        this.resumen = Objects.requireNonNull(resumen,
                "El resumen de la orden es obligatorio.");
        Objects.requireNonNull(documentos,
                "La lista de documentos de respaldo es obligatoria.");
        if (documentos.isEmpty() || documentos.size() > 5
                || documentos.stream().anyMatch(Objects::isNull)) {
            throw new IllegalArgumentException(
                    "La orden debe contener entre 1 y 5 documentos válidos.");
        }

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

    public List<DocumentoRespaldo> getDocumentos() {
        return documentos;
    }

    public byte[] getFirmaSolicitante() {
        return Arrays.copyOf(firmaSolicitante, firmaSolicitante.length);
    }

    public byte[] getLlavePublicaSolicitanteDer() {
        return Arrays.copyOf(llavePublicaSolicitanteDer, llavePublicaSolicitanteDer.length);
    }
}
