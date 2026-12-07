package securevault.server.red;

import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.BitacoraRepository;
import securevault.server.datos.EventoBitacora;

/** Atiende consultas de los eventos guardados en la bitácora. */
public final class ManejadorConsultarBitacora implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorConsultarBitacora.class.getName());

    private final BitacoraRepository repositorio;

    public ManejadorConsultarBitacora(BitacoraRepository repositorio) {
        this.repositorio = repositorio;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        try {
            List<EventoBitacora> eventos = repositorio.listarEventos();
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put("cantidad", Integer.toString(eventos.size()));

            for (int indice = 0; indice < eventos.size(); indice++) {
                EventoBitacora evento = eventos.get(indice);
                String prefijo = "evento." + indice + ".";

                campos.put(prefijo + "eventoId",
                        Long.toString(evento.getEventoId()));
                campos.put(prefijo + "fechaEpochMs",
                        Long.toString(evento.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId",
                        evento.getUsuarioId() == null
                                ? ""
                                : Long.toString(evento.getUsuarioId()));
                campos.put(prefijo + "accion", evento.getAccion());
                campos.put(prefijo + "resultado", evento.getResultado());
                campos.put(prefijo + "detalle", evento.getDetalle());
            }

            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo consultar la bitácora.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }
}
