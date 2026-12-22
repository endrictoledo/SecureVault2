/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

/**
 * Modelo de una fila de la tabla 'bitacora_seguridad'.
 * Incluye tanto fechaHora (legible para el Auditor) como timestampMs (exacto para SHA-256).
 */

/**
 *
 * @author endri
 */
public class EventoBitacora {

    private long idEvento;
    private String fechaHora;
    private long timestampMs;
    private String usuario;
    private String accion;
    private String detalle;
    private String hashAnterior;
    private String hashActual;

    public EventoBitacora() {
    }

    public EventoBitacora(
            long idEvento,
            String fechaHora,
            long timestampMs,
            String usuario,
            String accion,
            String detalle,
            String hashAnterior,
            String hashActual) {
        this.idEvento = idEvento;
        this.fechaHora = fechaHora;
        this.timestampMs = timestampMs;
        this.usuario = usuario;
        this.accion = accion;
        this.detalle = detalle;
        this.hashAnterior = hashAnterior;
        this.hashActual = hashActual;
    }

    /**
     * Cadena canónica EXACTA que coincide bit a bit con el registro GENESIS de tu 01_script_base_de_datos.sql.
     */
    public String obtenerCadenaCanonicaHash() {
        return idEvento + "|" + timestampMs + "|" + usuario + "|" + accion + "|" + detalle + "|" + hashAnterior;
    }

    public long getIdEvento() {
        return idEvento;
    }

    public String getFechaHora() {
        return fechaHora;
    }

    public long getTimestampMs() {
        return timestampMs;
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