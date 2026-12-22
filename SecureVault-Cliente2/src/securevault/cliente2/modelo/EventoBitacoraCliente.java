package securevault.cliente2.modelo;

/**
 * Modelo visual de un registro de bitacora_seguridad para la TableView del
 * Auditor.
 */
public final class EventoBitacoraCliente {

    private final long idEvento;
    private final String fechaHora;
    private final String usuario;
    private final String accion;
    private final String detalle;
    private final String hashAnterior;
    private final String hashActual;

    public EventoBitacoraCliente(
            long idEvento,
            String fechaHora,
            String usuario,
            String accion,
            String detalle,
            String hashAnterior,
            String hashActual) {
        this.idEvento = idEvento;
        this.fechaHora = fechaHora;
        this.usuario = usuario;
        this.accion = accion;
        this.detalle = detalle;
        this.hashAnterior = hashAnterior;
        this.hashActual = hashActual;
    }

    public long getIdEvento() {
        return idEvento;
    }

    public String getFechaHora() {
        return fechaHora;
    }

    public String getUsuario() {
        return usuario;
    }

    public String getAccion() {
        return accion;
    }

    public String getDetalle() {
        return detalle;
    }

    public String getHashAnterior() {
        return hashAnterior;
    }

    public String getHashActual() {
        return hashActual;
    }
}
