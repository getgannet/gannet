package manager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/trafficflow"
	"github.com/netbirdio/netbird/management/internals/shared/db"
	"github.com/netbirdio/netbird/shared/management/status"
)

const defaultDeleteBatchSize = 5000

type sqlRepository struct {
	settingsDB      *gorm.DB
	eventsDB        *gorm.DB
	deleteBatchSize int
}

// NewRepository returns a SQLite and PostgreSQL compatible traffic-flow repository backed by conn.
func NewRepository(conn *db.Conn) trafficflow.Repository {
	return NewSplitRepository(conn, conn)
}

// NewSplitRepository returns a traffic-flow repository that stores flow_settings on settingsConn
// and high-volume network_traffic_events on eventsConn. If eventsConn is nil, settingsConn is used for both.
func NewSplitRepository(settingsConn, eventsConn *db.Conn) trafficflow.Repository {
	if eventsConn == nil {
		eventsConn = settingsConn
	}
	return &sqlRepository{
		settingsDB:      settingsConn.DB(nil),
		eventsDB:        eventsConn.DB(nil),
		deleteBatchSize: defaultDeleteBatchSize,
	}
}

func (r *sqlRepository) GetFlowSettings(ctx context.Context, accountID trafficflow.AccountID) (*trafficflow.FlowSettings, error) {
	var fs trafficflow.FlowSettings
	err := r.settingsDB.WithContext(ctx).
		Where("account_id = ?", accountID).
		Take(&fs).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &trafficflow.FlowSettings{
			AccountID:  accountID,
			FlowGroups: []string{},
		}, nil
	}
	if err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("get flow settings: %v", err)
		return nil, status.Errorf(status.Internal, "get flow settings")
	}
	if fs.FlowGroups == nil {
		fs.FlowGroups = []string{}
	}
	return &fs, nil
}

func (r *sqlRepository) SaveFlowSettings(ctx context.Context, settings *trafficflow.FlowSettings) error {
	if settings == nil || settings.AccountID == "" {
		return status.Errorf(status.InvalidArgument, "account ID is required")
	}
	row := settings.Copy()
	if row.FlowGroups == nil {
		row.FlowGroups = []string{}
	}
	row.UpdatedAt = time.Now().UTC()

	if err := r.settingsDB.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "account_id"}},
			UpdateAll: true,
		}).
		Create(row).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", row.AccountID).Errorf("save flow settings: %v", err)
		return status.Errorf(status.Internal, "save flow settings")
	}
	return nil
}

func (r *sqlRepository) DeleteFlowSettingsByAccount(ctx context.Context, accountID trafficflow.AccountID) error {
	if err := r.settingsDB.WithContext(ctx).
		Where("account_id = ?", accountID).
		Delete(&trafficflow.FlowSettings{}).Error; err != nil {
		return fmt.Errorf("delete flow settings for account %s: %w", accountID, err)
	}
	return nil
}

func (r *sqlRepository) CreateBatch(ctx context.Context, events []*trafficflow.TrafficEvent) error {
	if len(events) == 0 {
		return nil
	}
	if err := r.eventsDB.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		CreateInBatches(events, 100).Error; err != nil {
		return fmt.Errorf("insert traffic events batch (count=%d): %w", len(events), err)
	}
	return nil
}

func (r *sqlRepository) ListByAccount(ctx context.Context, accountID trafficflow.AccountID, filter trafficflow.TrafficEventFilter) ([]*trafficflow.TrafficEvent, int64, error) {
	if err := filter.Validate(); err != nil {
		return nil, 0, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}

	sortColumn, err := filter.SortColumn()
	if err != nil {
		return nil, 0, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}
	sortDir, err := filter.SortDirectionSQL()
	if err != nil {
		return nil, 0, status.Errorf(status.InvalidArgument, "%s", err.Error())
	}

	base := applyTrafficEventFilters(
		r.eventsDB.WithContext(ctx).Model(&trafficflow.TrafficEvent{}).Where("account_id = ?", accountID),
		filter,
	)

	var totalCount int64
	if err := base.Count(&totalCount).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("count traffic events: %v", err)
		return nil, 0, status.Errorf(status.Internal, "count traffic events")
	}

	query := applyTrafficEventFilters(
		r.eventsDB.WithContext(ctx).Where("account_id = ?", accountID),
		filter,
	)

	orderClause := sortColumn + " " + sortDir
	if sortColumn != "id" {
		orderClause += ", id " + sortDir
	}

	var events []*trafficflow.TrafficEvent
	if err := query.
		Order(orderClause).
		Limit(filter.Limit()).
		Offset(filter.Offset()).
		Find(&events).Error; err != nil {
		log.WithContext(ctx).WithField("account_id", accountID).Errorf("list traffic events: %v", err)
		return nil, 0, status.Errorf(status.Internal, "list traffic events")
	}

	return events, totalCount, nil
}

func (r *sqlRepository) DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	var totalDeleted int64
	for {
		if err := ctx.Err(); err != nil {
			return totalDeleted, err
		}

		subQuery := r.eventsDB.WithContext(ctx).
			Model(&trafficflow.TrafficEvent{}).
			Select("id").
			Where("timestamp < ?", cutoff.UTC()).
			Order("timestamp ASC").
			Limit(r.deleteBatchSize)

		res := r.eventsDB.WithContext(ctx).
			Where("id IN (?)", subQuery).
			Delete(&trafficflow.TrafficEvent{})
		if res.Error != nil {
			return totalDeleted, fmt.Errorf("delete expired traffic events: %w", res.Error)
		}

		totalDeleted += res.RowsAffected
		if res.RowsAffected < int64(r.deleteBatchSize) {
			return totalDeleted, nil
		}
	}
}

func (r *sqlRepository) DeleteEventsByAccount(ctx context.Context, accountID trafficflow.AccountID) error {
	if err := r.eventsDB.WithContext(ctx).
		Where("account_id = ?", accountID).
		Delete(&trafficflow.TrafficEvent{}).Error; err != nil {
		return fmt.Errorf("delete traffic events for account %s: %w", accountID, err)
	}
	return nil
}

func applyTrafficEventFilters(query *gorm.DB, filter trafficflow.TrafficEventFilter) *gorm.DB {
	if filter.ReporterID != "" {
		query = query.Where("reporter_id = ?", filter.ReporterID)
	}
	if filter.UserID != "" {
		query = query.Where("user_id = ?", filter.UserID)
	}
	if filter.SourceID != "" {
		query = query.Where("source_id = ?", filter.SourceID)
	}
	if filter.DestinationID != "" {
		query = query.Where("destination_id = ?", filter.DestinationID)
	}
	if filter.Protocol != nil {
		query = query.Where("protocol = ?", *filter.Protocol)
	}
	if filter.EventType != "" {
		switch filter.EventType {
		case trafficflow.EventTypeStart:
			query = query.Where("(event_type = ? OR num_of_starts > 0)", filter.EventType)
		case trafficflow.EventTypeEnd:
			query = query.Where("(event_type = ? OR num_of_ends > 0)", filter.EventType)
		case trafficflow.EventTypeDrop:
			query = query.Where("(event_type = ? OR num_of_drops > 0)", filter.EventType)
		default:
			query = query.Where("event_type = ?", filter.EventType)
		}
	}
	if filter.ConnectionType != "" {
		query = query.Where("connection_type = ?", filter.ConnectionType)
	}
	if filter.Direction != "" {
		query = query.Where("direction = ?", filter.Direction)
	}
	if filter.StartDate != nil {
		query = query.Where("timestamp >= ?", filter.StartDate.UTC())
	}
	if filter.EndDate != nil {
		query = query.Where("timestamp <= ?", filter.EndDate.UTC())
	}
	if filter.Search != "" {
		pattern := "%" + escapeLike(strings.ToLower(filter.Search)) + "%"
		query = query.Where(
			"(LOWER(user_email) LIKE ? ESCAPE '!' OR "+
				"LOWER(user_name) LIKE ? ESCAPE '!' OR "+
				"LOWER(source_name) LIKE ? ESCAPE '!' OR "+
				"LOWER(source_address) LIKE ? ESCAPE '!' OR "+
				"LOWER(source_dns_label) LIKE ? ESCAPE '!' OR "+
				"LOWER(destination_name) LIKE ? ESCAPE '!' OR "+
				"LOWER(destination_address) LIKE ? ESCAPE '!' OR "+
				"LOWER(destination_dns_label) LIKE ? ESCAPE '!' OR "+
				"LOWER(policy_name) LIKE ? ESCAPE '!' OR "+
				"LOWER(flow_id) LIKE ? ESCAPE '!')",
			pattern, pattern, pattern, pattern, pattern,
			pattern, pattern, pattern, pattern, pattern,
		)
	}
	return query
}

func escapeLike(s string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return r.Replace(s)
}
